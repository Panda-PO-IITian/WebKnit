"""End-to-end Block 3 training, validation, locking, and held-out test orchestration.

Strict evaluation discipline enforced:
    1. Splits are created and locked once via ``split_manager`` (zero domain overlap).
    2. Pre-training feature quality audit runs strictly on the training partition.
    3. Hyperparameter tuning uses 3-fold ``StratifiedGroupKFold`` inside training only.
    4. Threshold selection, calibration checks, and provisional model selection use
       validation data ONLY—never the held-out test set.
    5. Locked pipelines and locked thresholds are evaluated ONCE on held-out test
       (with domain-grouped bootstrap 95% CIs) and ONCE on the independent unseen-domain
       URL-Phish V2 external benchmark.
"""

from __future__ import annotations

import gc
import json
import platform
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import psutil
import sklearn
import tldextract

from ml.data.data_validation import compute_file_sha256
from ml.data.loading import MANIFESTS_DIR, PROCESSED_DATA_DIR, PROJECT_ROOT
from ml.evaluation.calibration_analysis import evaluate_calibration
from ml.evaluation.classification_metrics import (
    compute_binary_classification_metrics,
    domain_grouped_bootstrap_ci,
    get_positive_scores,
    measure_prediction_latency,
)
from ml.evaluation.error_analysis import run_error_analysis
from ml.evaluation.subgroup_analysis import build_subgroup_attributes, run_subgroup_evaluation
from ml.evaluation.threshold_analysis import select_operating_threshold, sweep_thresholds
from ml.explainability.feature_importance import (
    compute_validation_permutation_importance,
    extract_native_feature_importance,
)
from ml.features.feature_schema import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    get_feature_schema_dict,
)
from ml.features.feature_validation import run_feature_quality_audit, validate_feature_dataframe
from ml.features.url_extractor import extract_diagnostic_is_https, extract_features_dataframe
from ml.inference.model_loader import (
    METADATA_DIR,
    MODELS_DIR,
    validate_model_metadata,
)
from ml.preprocessing.pipelines import (
    MODEL_NAMES,
    build_model_pipeline,
    get_preprocessing_description,
)
from ml.training.baseline import fit_and_score_dummy_baselines
from ml.training.hyperparameter_search import run_group_cv_search
from ml.training.split_manager import (
    CORPUS_VERSION,
    create_or_load_locked_splits,
    load_external_unseen_benchmark,
    sample_domain_grouped_training_subset,
)

FEATURES_CACHE_DIR = PROCESSED_DATA_DIR / "features"
METRICS_DIR = PROJECT_ROOT / "research" / "metrics"
EXPERIMENTS_DIR = PROJECT_ROOT / "research" / "experiments"
MODEL_VERSION = "v1.0.0-block3"

MODEL_KNOWN_LIMITATIONS: dict[str, list[str]] = {
    "logistic_regression": [
        "Linear decision boundary in standardized feature space cannot capture complex nonlinear feature interactions.",
        "Raw probabilities reflect training benchmark class prevalence (~34.6% phishing), not live browsing prevalence.",
        "URL-only offline model: cannot inspect live DNS, TLS certificates, redirects, or webpage DOM.",
    ],
    "decision_tree": [
        "Single axis-aligned tree has higher variance than ensemble methods and produces coarse step-function probabilities.",
        "Sensitive to small shifts in continuous thresholds (URL length, entropy) on unseen domains.",
        "URL-only offline model: cannot inspect live DNS, TLS certificates, redirects, or webpage DOM.",
    ],
    "random_forest": [
        "Larger serialized footprint and slower single-URL latency than linear models; less directly readable than a single tree or linear weights.",
        "Raw tree-vote proportions reflect training prevalence (~34.6%) and are not calibrated real-world probabilities.",
        "URL-only offline model: may miss short, clean-looking phishing URLs hosted on reputable cloud platforms.",
    ],
    "knn": [
        "Trained on a deterministic domain-grouped 40,000-row training subset (~8.6% of training data) due to 7.33 GB RAM and distance-computation scaling limits.",
        "High prediction latency and memory footprint because training vectors must be stored and queried at inference time.",
        "Distance metrics in 36 dimensions degrade on sparse indicators and unseen domain distributions.",
    ],
    "naive_bayes": [
        "Gaussian Naive Bayes assumes conditional independence and Gaussian distributions across features, both violated by correlated right-skewed URL counts and binary indicators.",
        "Produces extreme overconfident probabilities concentrated near 0.0 and 1.0 (high ECE and log loss).",
        "URL-only offline model: intended primarily as a fast probabilistic generative baseline.",
    ],
    "svm": [
        "LinearSVC produces signed hyperplane margins rather than calibrated probabilities.",
        "Linear boundary cannot capture nonlinear interactions between hostname structure, entropy, and path patterns.",
        "URL-only offline model: cannot inspect live DNS, TLS certificates, redirects, or webpage DOM.",
    ],
}


def _rss_mb() -> float:
    return round(psutil.Process().memory_info().rss / (1024 * 1024), 2)


def _get_or_extract_features(
    meta_df: pd.DataFrame,
    cache_path: Path,
    force_extract: bool = False,
) -> pd.DataFrame:
    """Extract and validate ``url_features_v1`` once, caching compact Parquet on disk."""
    FEATURES_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    if cache_path.exists() and not force_extract:
        df = pd.read_parquet(cache_path)
        if len(df) == len(meta_df):
            validate_feature_dataframe(df, raise_on_error=True)
            return df

    t0 = time.perf_counter()
    print(f"  Extracting {len(FEATURE_NAMES)} URL features for {len(meta_df):,} URLs ...")
    feats_df = extract_features_dataframe(meta_df["original_url"].tolist())
    validate_feature_dataframe(feats_df, raise_on_error=True)
    feats_df.to_parquet(cache_path, index=False, compression="snappy")
    print(
        f"  Cached validated features ({cache_path.stat().st_size / (1024 * 1024):.2f} MiB) "
        f"in {time.perf_counter() - t0:.2f}s -> {cache_path.relative_to(PROJECT_ROOT)}"
    )
    return feats_df


def _select_provisional_champion(
    val_summary: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Select provisional production candidate strictly from validation results & practical criteria.

    Policy (evaluated strictly on validation BEFORE touching held-out test):
        * Best overall validation candidate: highest (val PR-AUC, val locked F1).
        * Best interpretable baseline: best among {logistic_regression, decision_tree}
          by (val locked F1, val PR-AUC).
        * Provisional production candidate: among models with single-URL latency <= 50 ms
          and full-training coverage (not subset-constrained), pick highest composite
          balance of validation locked F1 + PR-AUC while enforcing FPR <= 5%.
    """
    all_names = list(val_summary.keys())
    best_overall = max(
        all_names,
        key=lambda m: (
            val_summary[m]["locked_val_metrics"]["pr_auc"] or 0.0,
            val_summary[m]["locked_val_metrics"]["f1_score"],
        ),
    )

    interp_pool = [m for m in ("logistic_regression", "decision_tree") if m in val_summary]
    best_interpretable = max(
        interp_pool,
        key=lambda m: (
            val_summary[m]["locked_val_metrics"]["f1_score"],
            val_summary[m]["locked_val_metrics"]["pr_auc"] or 0.0,
        ),
    )

    practical_pool = [
        m
        for m in all_names
        if not val_summary[m]["training_subset_info"]["subset_used"]
        and val_summary[m]["latency"]["single_url_latency_ms"] <= 50.0
        and (val_summary[m]["locked_val_metrics"]["false_positive_rate"] or 1.0) <= 0.055
    ]
    if not practical_pool:
        practical_pool = all_names

    provisional_champion = max(
        practical_pool,
        key=lambda m: (
            val_summary[m]["locked_val_metrics"]["f1_score"]
            + (val_summary[m]["locked_val_metrics"]["pr_auc"] or 0.0),
            -(val_summary[m]["locked_val_metrics"]["false_positive_rate"] or 1.0),
        ),
    )

    return {
        "selection_stage": "validation_only_pre_test_lock",
        "provisional_production_candidate": provisional_champion,
        "best_overall_validation_candidate": best_overall,
        "best_interpretable_baseline": best_interpretable,
        "selection_policy": (
            "Evaluated strictly on locked validation split prior to held-out test access. "
            "Requires full-training coverage, single-URL latency <= 50 ms, validation FPR <= 5.5%, "
            "and highest combined (validation locked F1 + validation PR-AUC)."
        ),
    }


def run_block3_training_and_evaluation(
    seed: int = 42,
    knn_train_subset: int = 40_000,
    n_bootstrap: int = 200,
    n_jobs: int = 4,
    force_feature_extract: bool = False,
) -> dict[str, Any]:
    """Execute the complete Block 3 workflow and persist artifacts, metadata, and metrics."""
    overall_t0 = time.perf_counter()
    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    EXPERIMENTS_DIR.mkdir(parents=True, exist_ok=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    METADATA_DIR.mkdir(parents=True, exist_ok=True)

    # Save versioned feature schema manifest
    (MANIFESTS_DIR / "feature_schema_v1.json").write_text(
        json.dumps(get_feature_schema_dict(), indent=2), encoding="utf-8"
    )

    # -------------------------------------------------------------------------
    # 1. Lock or load domain-grouped 70/15/15 splits
    # -------------------------------------------------------------------------
    print("\n=== [1/7] Creating / Loading Locked 70/15/15 Domain-Grouped Splits ===")
    manifest_df, split_summary = create_or_load_locked_splits(seed=seed, overwrite=False)
    for sname, sinfo in split_summary["split_distributions"].items():
        print(
            f"  {sname:5s}: rows={sinfo['rows']:7,d} ({sinfo['row_share_pct']:5.2f}%) | "
            f"domains={sinfo['registrable_domains']:7,d} ({sinfo['domain_share_pct']:5.2f}%) | "
            f"phish={sinfo['phishing_pct']:5.2f}%"
        )

    # -------------------------------------------------------------------------
    # 2. Extract / load cached url_features_v1 & run pre-training Feature Quality Audit
    # -------------------------------------------------------------------------
    print("\n=== [2/7] Extracting Features & Running Pre-Training Feature Quality Audit ===")
    corpus_feat_cache = FEATURES_CACHE_DIR / f"{CORPUS_VERSION}_{FEATURE_SCHEMA_VERSION}.parquet"
    feats_df = _get_or_extract_features(
        manifest_df, corpus_feat_cache, force_extract=force_feature_extract
    )
    is_https_all = extract_diagnostic_is_https(manifest_df["original_url"].tolist())

    train_mask = (manifest_df["split"] == "train").to_numpy()
    val_mask = (manifest_df["split"] == "val").to_numpy()
    test_mask = (manifest_df["split"] == "test").to_numpy()

    y_all = manifest_df["standard_label"].to_numpy(dtype=np.int32)
    x_train_df = feats_df.loc[train_mask]
    y_train = y_all[train_mask]
    groups_train = manifest_df.loc[train_mask, "registrable_domain"].astype(str).to_numpy()

    print("  Running feature quality & source-association audit strictly on training split ...")
    fq_audit = run_feature_quality_audit(
        x_train_df,
        y_train,
        dataset_ids=manifest_df.loc[train_mask, "dataset_id"],
        diagnostic_is_https=is_https_all[train_mask],
        corr_threshold=0.85,
    )
    (METRICS_DIR / "feature_quality_audit_v1.json").write_text(
        json.dumps(fq_audit, indent=2), encoding="utf-8"
    )
    pd.DataFrame(fq_audit["per_feature_summary"]).to_csv(
        METRICS_DIR / "feature_quality_summary_v1.csv", index=False
    )
    print(
        f"  Feature audit: valid={fq_audit['schema_validation']['valid']}, "
        f"constant={len(fq_audit['constant_features'])}, "
        f"near_constant={len(fq_audit['near_constant_features'])}, "
        f"high_corr_pairs={len(fq_audit['high_correlation_pairs'])}, "
        f"excluded_is_https_source_V={fq_audit['excluded_candidate_is_https_audit']['cramers_v_with_dataset_source']}"
    )

    # Convert to compact float32 matrices & free full feature DataFrame from working memory
    x_train = feats_df.loc[train_mask].to_numpy(dtype=np.float32)
    x_val = feats_df.loc[val_mask].to_numpy(dtype=np.float32)
    x_test = feats_df.loc[test_mask].to_numpy(dtype=np.float32)
    y_val = y_all[val_mask]
    y_test = y_all[test_mask]

    val_meta_df = manifest_df.loc[val_mask].reset_index(drop=True)
    test_meta_df = manifest_df.loc[test_mask].reset_index(drop=True)
    val_feats_df = feats_df.loc[val_mask].reset_index(drop=True)
    test_feats_df = feats_df.loc[test_mask].reset_index(drop=True)
    val_is_https = is_https_all[val_mask]
    test_is_https = is_https_all[test_mask]

    # Build KNN deterministic domain-grouped training subset
    train_meta_slim = manifest_df.loc[train_mask, ["registrable_domain", "standard_label"]].reset_index(drop=True)
    knn_idx, knn_subset_info = sample_domain_grouped_training_subset(
        train_meta_slim, target_rows=knn_train_subset, seed=seed
    )
    del feats_df, x_train_df, train_meta_slim
    gc.collect()
    print(f"  Working RAM after matrix prep: {_rss_mb():.1f} MiB")

    # -------------------------------------------------------------------------
    # 3. DummyClassifier Baselines (Validation first)
    # -------------------------------------------------------------------------
    print("\n=== [3/7] Evaluating DummyClassifier Baselines on Validation ===")
    val_dummies = fit_and_score_dummy_baselines(x_train, y_train, x_val, random_state=seed)
    baseline_val_results: dict[str, Any] = {}
    for bname, bout in val_dummies.items():
        m = compute_binary_classification_metrics(
            y_val, bout["y_pred"], bout["y_score"], score_type="probability"
        )
        baseline_val_results[bname] = {
            "strategy": bout["strategy"],
            "train_time_seconds": bout["train_time_seconds"],
            "metrics": m,
        }
        print(
            f"  {bname:22s}: acc={m['accuracy']:.4f} prec={m['precision']:.4f} "
            f"rec={m['recall']:.4f} f1={m['f1_score']:.4f} roc={m['roc_auc']:.4f} pr={m['pr_auc']:.4f}"
        )

    # -------------------------------------------------------------------------
    # 4. Controlled Group-CV Tuning + Training + Validation Analysis for All 6 Models
    # -------------------------------------------------------------------------
    print("\n=== [4/7] Tuning & Training All Six Required Models (Validation Only) ===")
    val_subgroups_df = build_subgroup_attributes(val_meta_df, val_feats_df, val_is_https)

    fitted_pipelines: dict[str, Any] = {}
    tuning_results: dict[str, Any] = {}
    val_results: dict[str, Any] = {}
    threshold_results: dict[str, Any] = {}
    calibration_val_results: dict[str, Any] = {}
    feature_importances: dict[str, Any] = {}
    val_scores_cache: dict[str, tuple[np.ndarray, str]] = {}

    for model_name in MODEL_NAMES:
        print(f"\n--- Model: {model_name} ---")
        if model_name == "knn":
            xm_tr = x_train[knn_idx]
            ym_tr = y_train[knn_idx]
            gm_tr = groups_train[knn_idx]
            subset_info = knn_subset_info
            print(
                f"  Using documented domain-grouped KNN training subset: "
                f"{subset_info['actual_rows_selected']:,} rows ({subset_info['domains_selected']:,} domains)"
            )
        else:
            xm_tr = x_train
            ym_tr = y_train
            gm_tr = groups_train
            subset_info = {
                "subset_used": False,
                "actual_rows_selected": int(len(x_train)),
                "full_training_rows": int(len(x_train)),
                "subset_share_of_train_pct": 100.0,
                "domains_selected": int(split_summary["split_distributions"]["train"]["registrable_domains"]),
            }

        # Group-aware 3-fold CV strictly inside training partition
        tune = run_group_cv_search(
            model_name,
            xm_tr,
            ym_tr,
            gm_tr,
            n_splits=3,
            random_state=seed,
            n_jobs=n_jobs,
        )
        tuning_results[model_name] = tune
        best_params = tune["selected_params"]
        print(
            f"  CV tuned ({tune['num_trials']} trials in {tune['total_tuning_seconds']:.1f}s): "
            f"params={best_params}, cv_pr_auc={tune['best_cv_pr_auc_mean']:.4f} "
            f"(±{tune['best_cv_pr_auc_std']:.4f}), overfit_gap={tune['best_overfitting_f1_gap']:+.4f}"
        )

        # Fit final model on full model-training partition with selected params
        rss_before = _rss_mb()
        fit_t0 = time.perf_counter()
        pipe = build_model_pipeline(model_name, params=best_params, random_state=seed, n_jobs=n_jobs)
        pipe.fit(xm_tr, ym_tr)
        fit_sec = time.perf_counter() - fit_t0
        rss_after = _rss_mb()

        # Evaluate on FULL locked validation split
        val_scores, score_type = get_positive_scores(pipe, x_val)
        val_scores_cache[model_name] = (val_scores, score_type)
        default_thr = 0.5 if score_type == "probability" else 0.0
        default_val_preds = (val_scores >= default_thr).astype(np.int32)
        default_val_metrics = compute_binary_classification_metrics(
            y_val, default_val_preds, val_scores, score_type=score_type
        )

        # Validation threshold selection (locked strictly before held-out test!)
        sweep_rows = sweep_thresholds(y_val, val_scores, score_type=score_type)
        thr_decision = select_operating_threshold(sweep_rows, score_type=score_type)
        locked_thr = thr_decision["selected_threshold"]
        locked_val_preds = (val_scores >= locked_thr).astype(np.int32)
        locked_val_metrics = compute_binary_classification_metrics(
            y_val, locked_val_preds, val_scores, score_type=score_type
        )

        # Calibration diagnostics on raw validation scores (NO automatic calibration!)
        cal_val = evaluate_calibration(
            y_val,
            val_scores,
            score_type=score_type,
            dataset_sources=val_meta_df["dataset_id"],
        )

        # Latency measurement
        latency = measure_prediction_latency(pipe, x_val, single_repeats=50, batch_sample_size=10_000)

        # Native feature importances
        fi = extract_native_feature_importance(model_name, pipe)
        feature_importances[model_name] = fi

        fitted_pipelines[model_name] = pipe
        threshold_results[model_name] = thr_decision
        calibration_val_results[model_name] = cal_val
        val_results[model_name] = {
            "model_name": model_name,
            "score_type": score_type,
            "selected_hyperparameters": best_params,
            "training_subset_info": subset_info,
            "fit_time_seconds": round(fit_sec, 4),
            "rss_before_mb": rss_before,
            "rss_after_mb": rss_after,
            "latency": latency,
            "default_threshold": default_thr,
            "default_val_metrics": default_val_metrics,
            "selected_operating_threshold": locked_thr,
            "locked_val_metrics": locked_val_metrics,
            "validation_calibration_summary": {
                "applicable": cal_val["applicable"],
                "brier_score": cal_val.get("brier_score"),
                "log_loss": cal_val.get("log_loss"),
                "ece_uniform_10bin": cal_val.get("ece_uniform_10bin"),
                "ece_quantile_10bin": cal_val.get("ece_quantile_10bin"),
            },
        }
        print(
            f"  VAL (locked thr={locked_thr}): "
            f"F1={locked_val_metrics['f1_score']:.4f} | PR-AUC={locked_val_metrics['pr_auc']:.4f} | "
            f"ROC-AUC={locked_val_metrics['roc_auc']:.4f} | Rec={locked_val_metrics['recall']:.4f} | "
            f"Prec={locked_val_metrics['precision']:.4f} | FPR={locked_val_metrics['false_positive_rate']:.4f} | "
            f"fit={fit_sec:.2f}s | lat={latency['single_url_latency_ms']:.2f}ms/url"
        )
        gc.collect()

    # -------------------------------------------------------------------------
    # 5. Select Provisional Champion STRICTLY on Validation & Lock All Models
    # -------------------------------------------------------------------------
    print("\n=== [5/7] Locking Validation-Based Provisional Model Selection ===")
    selection_decision = _select_provisional_champion(val_results)
    champion_name = selection_decision["provisional_production_candidate"]
    print(f"  Provisional production candidate : {champion_name}")
    print(f"  Best overall validation candidate: {selection_decision['best_overall_validation_candidate']}")
    print(f"  Best interpretable baseline      : {selection_decision['best_interpretable_baseline']}")

    # Validation permutation importance + validation error & subgroup analysis for provisional champion
    print(f"  Computing validation permutation importance & error analysis for '{champion_name}' ...")
    champ_perm_imp = compute_validation_permutation_importance(
        fitted_pipelines[champion_name], x_val, y_val, sample_size=15_000, n_repeats=5, random_state=seed
    )
    feature_importances[f"{champion_name}_validation_permutation"] = {
        "model_name": champion_name,
        "method": "validation_permutation_importance_pr_auc_drop (n=15000, repeats=5)",
        "features": champ_perm_imp,
    }
    champ_val_scores, champ_score_type = val_scores_cache[champion_name]
    champ_thr = val_results[champion_name]["selected_operating_threshold"]
    champ_val_err_df, champ_val_err_summary = run_error_analysis(
        val_meta_df, val_feats_df, val_is_https, y_val, champ_val_scores, champ_thr, seed=seed
    )
    champ_val_err_df.to_csv(EXPERIMENTS_DIR / "champion_val_errors_v1.csv", index=False)
    champ_val_subgroups = run_subgroup_evaluation(
        y_val, champ_val_scores, champ_thr, champ_score_type, val_subgroups_df
    )

    # Free validation scores cache before test evaluation
    del val_scores_cache, val_subgroups_df
    gc.collect()

    # -------------------------------------------------------------------------
    # 6. SINGLE FINAL HELD-OUT TEST EVALUATION + INDEPENDENT EXTERNAL BENCHMARK
    # -------------------------------------------------------------------------
    print("\n=== [6/7] Final Held-Out Test Evaluation (Locked Pipelines & Thresholds) ===")
    test_dummies = fit_and_score_dummy_baselines(x_train, y_train, x_test, random_state=seed)
    baseline_test_results: dict[str, Any] = {}
    for bname, bout in test_dummies.items():
        m = compute_binary_classification_metrics(
            y_test, bout["y_pred"], bout["y_score"], score_type="probability"
        )
        baseline_test_results[bname] = {"strategy": bout["strategy"], "metrics": m}

    test_subgroups_df = build_subgroup_attributes(test_meta_df, test_feats_df, test_is_https)
    test_domains_arr = test_meta_df["registrable_domain"].astype(str).to_numpy()

    test_results: dict[str, Any] = {}
    subgroup_test_results: dict[str, Any] = {}
    calibration_test_results: dict[str, Any] = {}
    test_scores_for_charts: dict[str, tuple[np.ndarray, str]] = {}

    for model_name in MODEL_NAMES:
        pipe = fitted_pipelines[model_name]
        locked_thr = val_results[model_name]["selected_operating_threshold"]
        test_scores, score_type = get_positive_scores(pipe, x_test)
        test_scores_for_charts[model_name] = (test_scores, score_type)
        test_preds = (test_scores >= locked_thr).astype(np.int32)

        tm = compute_binary_classification_metrics(y_test, test_preds, test_scores, score_type=score_type)
        cal_test = evaluate_calibration(
            y_test, test_scores, score_type=score_type, dataset_sources=test_meta_df["dataset_id"]
        )
        boot_ci = domain_grouped_bootstrap_ci(
            y_test, test_scores, locked_thr, test_domains_arr, n_bootstrap=n_bootstrap, seed=seed
        )
        sub_test = run_subgroup_evaluation(
            y_test, test_scores, locked_thr, score_type, test_subgroups_df
        )

        test_results[model_name] = {
            "model_name": model_name,
            "locked_threshold": locked_thr,
            "score_type": score_type,
            "test_metrics": tm,
            "domain_grouped_bootstrap_ci": boot_ci,
        }
        calibration_test_results[model_name] = cal_test
        subgroup_test_results[model_name] = sub_test
        print(
            f"  TEST {model_name:20s}: "
            f"F1={tm['f1_score']:.4f} [{boot_ci['intervals']['f1_score']['ci_lower']:.4f}, {boot_ci['intervals']['f1_score']['ci_upper']:.4f}] | "
            f"PR-AUC={tm['pr_auc']:.4f} | ROC={tm['roc_auc']:.4f} | "
            f"Rec={tm['recall']:.4f} | Prec={tm['precision']:.4f} | FPR={tm['false_positive_rate']:.4f}"
        )

    # Locked held-out test error analysis for provisional champion
    champ_test_scores, _ = test_scores_for_charts[champion_name]
    champ_test_err_df, champ_test_err_summary = run_error_analysis(
        test_meta_df, test_feats_df, test_is_https, y_test, champ_test_scores, champ_thr, seed=seed
    )
    champ_test_err_df.to_csv(EXPERIMENTS_DIR / "champion_test_errors_v1.csv", index=False)

    # Independent External Generalization Benchmark (URL-Phish V2, unseen domains only)
    print("\n=== Evaluating Locked Models on Independent External Benchmark (URL-Phish V2 Unseen Domains) ===")
    approved_domains = set(manifest_df["registrable_domain"].astype(str))
    approved_fps = set(manifest_df["url_fingerprint"].astype(str))
    ext_df, ext_meta_summary = load_external_unseen_benchmark(approved_domains, approved_fps)
    ext_feat_cache = FEATURES_CACHE_DIR / f"external_url_phish_v2_{FEATURE_SCHEMA_VERSION}.parquet"
    ext_feats_df = _get_or_extract_features(ext_df, ext_feat_cache, force_extract=force_feature_extract)
    x_ext = ext_feats_df.to_numpy(dtype=np.float32)
    y_ext = ext_df["standard_label"].to_numpy(dtype=np.int32)

    external_results: dict[str, Any] = {"dataset_summary": ext_meta_summary, "models": {}}
    for model_name in MODEL_NAMES:
        pipe = fitted_pipelines[model_name]
        locked_thr = val_results[model_name]["selected_operating_threshold"]
        ext_scores, score_type = get_positive_scores(pipe, x_ext)
        ext_preds = (ext_scores >= locked_thr).astype(np.int32)
        em = compute_binary_classification_metrics(y_ext, ext_preds, ext_scores, score_type=score_type)
        external_results["models"][model_name] = {
            "locked_threshold": locked_thr,
            "score_type": score_type,
            "metrics": em,
        }
        print(
            f"  EXT-URL-Phish-V2 {model_name:20s}: "
            f"F1={em['f1_score']:.4f} | PR-AUC={em['pr_auc']:.4f} | ROC={em['roc_auc']:.4f} | "
            f"Rec={em['recall']:.4f} | Prec={em['precision']:.4f} | FPR={em['false_positive_rate']:.4f}"
        )

    del x_ext, ext_feats_df, ext_df
    gc.collect()

    # -------------------------------------------------------------------------
    # 7. Save Artifacts, SHA-256 Hashes, Complete Metadata & Machine-Readable Metrics
    # -------------------------------------------------------------------------
    print("\n=== [7/7] Saving Fitted Model Artifacts, Metadata & Versioned Research Metrics ===")
    trained_at = datetime.now(UTC).isoformat()
    env_info = {
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "numpy": np.__version__,
        "pandas": pd.__version__,
        "scikit_learn": sklearn.__version__,
        "joblib": joblib.__version__,
        "tldextract": tldextract.__version__,
    }

    registry_entries: dict[str, Any] = {}
    comparison_rows: list[dict[str, Any]] = []

    for model_name in MODEL_NAMES:
        model_dir = MODELS_DIR / model_name
        model_dir.mkdir(parents=True, exist_ok=True)
        model_path = model_dir / "model.joblib"
        joblib.dump(fitted_pipelines[model_name], model_path, compress=3)
        art_sha = compute_file_sha256(model_path)
        art_size = model_path.stat().st_size

        role = (
            "provisional_production_candidate"
            if model_name == champion_name
            else "experimental_comparison"
        )
        vr = val_results[model_name]
        tr = test_results[model_name]
        er = external_results["models"][model_name]

        metadata = {
            "model_name": model_name,
            "model_version": MODEL_VERSION,
            "role": role,
            "training_dataset_id": CORPUS_VERSION,
            "dataset_manifest_version": "1.0",
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "feature_names": list(FEATURE_NAMES),
            "training_split_id": split_summary["split_id"],
            "training_subset_info": vr["training_subset_info"],
            "hyperparameters": vr["selected_hyperparameters"],
            "preprocessing_steps": get_preprocessing_description(model_name),
            "positive_class_definition": "1 = phishing (0 = legitimate / benign)",
            "training_date_utc": trained_at,
            "environment": env_info,
            "random_seed": int(seed),
            "selected_operating_threshold": vr["selected_operating_threshold"],
            "score_type": vr["score_type"],
            "threshold_selection_policy": threshold_results[model_name]["selection_policy"],
            "fit_time_seconds": vr["fit_time_seconds"],
            "tuning_time_seconds": tuning_results[model_name]["total_tuning_seconds"],
            "latency": vr["latency"],
            "validation_metrics": vr["locked_val_metrics"],
            "validation_default_threshold_metrics": vr["default_val_metrics"],
            "validation_calibration": vr["validation_calibration_summary"],
            "test_metrics": tr["test_metrics"],
            "test_domain_grouped_bootstrap_ci": tr["domain_grouped_bootstrap_ci"],
            "external_unseen_benchmark_url_phish_v2": er["metrics"],
            "known_limitations": MODEL_KNOWN_LIMITATIONS[model_name],
            "artifact_relative_path": model_path.relative_to(PROJECT_ROOT).as_posix(),
            "artifact_size_bytes": art_size,
            "artifact_sha256": art_sha,
        }
        meta_check = validate_model_metadata(metadata)
        if not meta_check["valid"]:
            raise RuntimeError(f"Generated invalid metadata for {model_name}: {meta_check}")

        meta_path = METADATA_DIR / f"{model_name}_metadata.json"
        meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
        print(
            f"  Saved {model_name:20s}: {art_size / (1024 * 1024):.2f} MiB "
            f"(sha256={art_sha[:12]}..., role={role})"
        )

        registry_entries[model_name] = {
            "role": role,
            "model_version": MODEL_VERSION,
            "artifact_relative_path": metadata["artifact_relative_path"],
            "metadata_relative_path": meta_path.relative_to(PROJECT_ROOT).as_posix(),
            "artifact_size_bytes": art_size,
            "artifact_sha256": art_sha,
            "selected_operating_threshold": vr["selected_operating_threshold"],
            "score_type": vr["score_type"],
            "val_f1": vr["locked_val_metrics"]["f1_score"],
            "val_pr_auc": vr["locked_val_metrics"]["pr_auc"],
            "test_f1": tr["test_metrics"]["f1_score"],
            "test_pr_auc": tr["test_metrics"]["pr_auc"],
            "external_pr_auc": er["metrics"]["pr_auc"],
        }

        vm = vr["locked_val_metrics"]
        tm = tr["test_metrics"]
        em = er["metrics"]
        comparison_rows.append(
            {
                "model_name": model_name,
                "role": role,
                "score_type": vr["score_type"],
                "train_rows": vr["training_subset_info"]["actual_rows_selected"],
                "locked_threshold": vr["selected_operating_threshold"],
                "val_accuracy": vm["accuracy"],
                "val_precision": vm["precision"],
                "val_recall": vm["recall"],
                "val_f1": vm["f1_score"],
                "val_specificity": vm["specificity"],
                "val_fpr": vm["false_positive_rate"],
                "val_roc_auc": vm["roc_auc"],
                "val_pr_auc": vm["pr_auc"],
                "val_brier": vm["brier_score"],
                "val_ece_10bin": vr["validation_calibration_summary"]["ece_uniform_10bin"],
                "test_accuracy": tm["accuracy"],
                "test_precision": tm["precision"],
                "test_recall": tm["recall"],
                "test_f1": tm["f1_score"],
                "test_specificity": tm["specificity"],
                "test_fpr": tm["false_positive_rate"],
                "test_roc_auc": tm["roc_auc"],
                "test_pr_auc": tm["pr_auc"],
                "ext_url_phish_v2_f1": em["f1_score"],
                "ext_url_phish_v2_roc_auc": em["roc_auc"],
                "ext_url_phish_v2_pr_auc": em["pr_auc"],
                "ext_url_phish_v2_recall": em["recall"],
                "ext_url_phish_v2_fpr": em["false_positive_rate"],
                "fit_time_sec": vr["fit_time_seconds"],
                "tuning_time_sec": tuning_results[model_name]["total_tuning_seconds"],
                "single_url_latency_ms": vr["latency"]["single_url_latency_ms"],
                "batch_ms_per_1k": vr["latency"]["batch_latency_ms_per_1000_urls"],
                "artifact_size_mb": round(art_size / (1024 * 1024), 4),
            }
        )

    registry_payload = {
        "schema_version": "1.0",
        "generated_at_utc": trained_at,
        "corpus_version": CORPUS_VERSION,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "split_id": split_summary["split_id"],
        "selection_decision": selection_decision,
        "models": registry_entries,
    }
    (METADATA_DIR / "model_registry.json").write_text(
        json.dumps(registry_payload, indent=2), encoding="utf-8"
    )

    # Save versioned machine-readable metrics under research/metrics/
    model_comp_json = {
        "schema_version": "1.0",
        "generated_at_utc": trained_at,
        "total_pipeline_runtime_seconds": round(time.perf_counter() - overall_t0, 2),
        "corpus_version": CORPUS_VERSION,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "split_id": split_summary["split_id"],
        "selection_decision": selection_decision,
        "baselines_validation": baseline_val_results,
        "baselines_test": baseline_test_results,
        "models_validation": val_results,
        "models_test": test_results,
        "external_benchmark_url_phish_v2": external_results,
    }
    (METRICS_DIR / "model_comparison_v1.json").write_text(
        json.dumps(model_comp_json, indent=2), encoding="utf-8"
    )
    pd.DataFrame(comparison_rows).to_csv(METRICS_DIR / "model_comparison_v1.csv", index=False)

    (METRICS_DIR / "hyperparameter_tuning_v1.json").write_text(
        json.dumps(
            {"schema_version": "1.0", "generated_at_utc": trained_at, "models": tuning_results},
            indent=2,
        ),
        encoding="utf-8",
    )
    (METRICS_DIR / "threshold_analysis_v1.json").write_text(
        json.dumps(
            {"schema_version": "1.0", "generated_at_utc": trained_at, "models": threshold_results},
            indent=2,
        ),
        encoding="utf-8",
    )
    # Flatten threshold sweep CSV
    thr_csv_rows = []
    for mname, tinfo in threshold_results.items():
        for r in tinfo["sweep_table"]:
            thr_csv_rows.append({"model_name": mname, "score_type": tinfo["score_type"], **r})
    pd.DataFrame(thr_csv_rows).to_csv(METRICS_DIR / "threshold_analysis_v1.csv", index=False)

    (METRICS_DIR / "calibration_analysis_v1.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "generated_at_utc": trained_at,
                "validation": calibration_val_results,
                "test": calibration_test_results,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (METRICS_DIR / "subgroup_evaluation_v1.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "generated_at_utc": trained_at,
                "champion_validation": champ_val_subgroups,
                "all_models_test": subgroup_test_results,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    # Flatten champion test subgroup CSV
    sub_csv_rows = []
    for dim_rows in subgroup_test_results[champion_name]["dimensions"].values():
        sub_csv_rows.extend(dim_rows)
    pd.DataFrame(sub_csv_rows).to_csv(METRICS_DIR / "subgroup_evaluation_v1.csv", index=False)

    (METRICS_DIR / "error_analysis_v1.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "generated_at_utc": trained_at,
                "champion_model": champion_name,
                "champion_threshold": champ_thr,
                "validation_errors": champ_val_err_summary,
                "test_errors": champ_test_err_summary,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (METRICS_DIR / "feature_importance_v1.json").write_text(
        json.dumps(
            {"schema_version": "1.0", "generated_at_utc": trained_at, "models": feature_importances},
            indent=2,
        ),
        encoding="utf-8",
    )
    (METRICS_DIR / "external_benchmark_v1.json").write_text(
        json.dumps(external_results, indent=2), encoding="utf-8"
    )
    ext_rows = [
        {"model_name": mname, "locked_threshold": info["locked_threshold"], **info["metrics"]}
        for mname, info in external_results["models"].items()
    ]
    pd.DataFrame(ext_rows).to_csv(METRICS_DIR / "external_benchmark_v1.csv", index=False)

    print(
        f"\nBlock 3 training & evaluation finished cleanly in "
        f"{model_comp_json['total_pipeline_runtime_seconds']:.1f}s!"
    )
    return {
        "model_comparison": model_comp_json,
        "split_summary": split_summary,
        "feature_quality": fq_audit,
        "threshold_results": threshold_results,
        "calibration_val": calibration_val_results,
        "calibration_test": calibration_test_results,
        "subgroup_test": subgroup_test_results,
        "error_analysis": {
            "champion_model": champion_name,
            "validation": champ_val_err_summary,
            "test": champ_test_err_summary,
        },
        "feature_importances": feature_importances,
        "test_scores_for_charts": test_scores_for_charts,
        "y_test": y_test,
    }
