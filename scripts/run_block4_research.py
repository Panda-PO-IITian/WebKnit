"""End-to-end reproducible runner for WebKnit Block 4: PCA, K-Means, DBSCAN, and Regression Research.

Strict isolation guarantees:
    * Reads locked Block 3 split manifest and validated 36-feature Parquet strictly read-only.
    * Uses ONLY ``train`` for fitting unsupervised transformers/models and ``val`` for
      projection, exploratory visualization, and PCA-vs-original classification comparisons.
    * NEVER touches held-out phishing ``test`` or external ``URL-Phish V2`` for tuning/selection.
    * NEVER modifies raw datasets, split manifests, or Block 3 model artifacts.
    * Runs separate supplementary regression research on UCI RT-IoT2022 under ``research/regression_lab/``.
"""

from __future__ import annotations

import gc
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import psutil

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.clustering.cluster_analysis import render_dbscan_charts, render_kmeans_charts
from ml.clustering.dbscan import run_dbscan_research
from ml.clustering.kmeans import run_kmeans_research
from ml.clustering.sampling import sample_domain_aware_indices
from ml.data.data_validation import compute_file_sha256
from ml.data.loading import PROCESSED_DATA_DIR
from ml.dimensionality_reduction.pca_evaluation import (
    build_loading_table,
    compute_feature_component_correlations,
    run_pca_classification_comparison,
    summarize_top_loadings_by_pc,
)
from ml.dimensionality_reduction.pca_pipeline import (
    PREPROCESSING_MODES,
    fit_pca_experiment,
    get_feature_treatment_table,
)
from ml.dimensionality_reduction.pca_visualization import render_pca_charts
from ml.features.feature_schema import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from ml.features.feature_validation import validate_feature_dataframe
from ml.regression.regression_analysis import render_regression_charts
from ml.regression.train_regressors import run_regression_research
from ml.training.split_manager import (
    CORPUS_VERSION,
    SPLIT_MANIFEST_PARQUET,
    SPLIT_SUMMARY_JSON,
    sample_domain_grouped_training_subset,
)

METRICS_DIR = PROJECT_ROOT / "research" / "metrics"
REGRESSION_LAB_DIR = PROJECT_ROOT / "research" / "regression_lab"
CHARTS_DIR = PROJECT_ROOT / "reports" / "charts" / "statistical_analysis"
REGISTRY_PATH = PROJECT_ROOT / "artifacts" / "model_metadata" / "model_registry.json"
FEATURES_PARQUET = PROCESSED_DATA_DIR / "features" / f"{CORPUS_VERSION}_{FEATURE_SCHEMA_VERSION}.parquet"


def _rss_mb() -> float:
    return round(psutil.Process().memory_info().rss / (1024 * 1024), 2)


def _snapshot_immutable_hashes() -> dict[str, str]:
    """Capture SHA-256 hashes of locked split manifest and Block 3 artifacts to verify zero mutation."""
    hashes = {
        "split_manifest_v1.parquet": compute_file_sha256(SPLIT_MANIFEST_PARQUET),
        "model_registry.json": compute_file_sha256(REGISTRY_PATH),
    }
    reg = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    for mname, info in reg["models"].items():
        hashes[f"artifact:{mname}"] = compute_file_sha256(PROJECT_ROOT / info["artifact_relative_path"])
    return hashes


def main() -> None:
    overall_t0 = time.perf_counter()
    seed = 42
    generated_at = datetime.now(UTC).isoformat()

    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    REGRESSION_LAB_DIR.mkdir(parents=True, exist_ok=True)
    CHARTS_DIR.mkdir(parents=True, exist_ok=True)

    print("=== [0/5] Pre-Flight Verification of Block 3 Data, Splits & Artifacts ===")
    hashes_before = _snapshot_immutable_hashes()
    split_summary = json.loads(SPLIT_SUMMARY_JSON.read_text(encoding="utf-8"))
    if hashes_before["split_manifest_v1.parquet"] != split_summary["split_manifest_sha256"]:
        raise RuntimeError("Split manifest SHA-256 mismatch before Block 4 start!")

    manifest_df = pd.read_parquet(
        SPLIT_MANIFEST_PARQUET,
        columns=["split", "standard_label", "registrable_domain", "dataset_id"],
    )
    feats_df = pd.read_parquet(FEATURES_PARQUET)
    val_check = validate_feature_dataframe(feats_df, raise_on_error=True)
    if len(manifest_df) != len(feats_df) or list(feats_df.columns) != list(FEATURE_NAMES):
        raise RuntimeError("Feature matrix row count or column order mismatch with split manifest!")
    print(
        f"  Verified {len(feats_df):,} rows x {len(FEATURE_NAMES)} features "
        f"(schema={val_check['feature_schema_version']}, valid={val_check['valid']}, RSS={_rss_mb():.1f} MiB)"
    )

    train_mask = (manifest_df["split"] == "train").to_numpy()
    val_mask = (manifest_df["split"] == "val").to_numpy()

    x_train = feats_df.loc[train_mask].to_numpy(dtype=np.float32)
    y_train = manifest_df.loc[train_mask, "standard_label"].to_numpy(dtype=np.int32)
    train_domains = manifest_df.loc[train_mask, "registrable_domain"].astype(str).to_numpy()

    x_val = feats_df.loc[val_mask].to_numpy(dtype=np.float32)
    y_val = manifest_df.loc[val_mask, "standard_label"].to_numpy(dtype=np.int32)
    val_domains = manifest_df.loc[val_mask, "registrable_domain"].astype(str).to_numpy()
    val_feats_df = feats_df.loc[val_mask].reset_index(drop=True)
    train_feats_df = feats_df.loc[train_mask].reset_index(drop=True)

    # Free full DataFrame (test rows are NEVER used in Block 4!)
    del feats_df
    gc.collect()
    print(
        f"  Loaded train ({len(x_train):,} rows) and val ({len(x_val):,} rows) ONLY. "
        f"Test partition explicitly unloaded (RSS={_rss_mb():.1f} MiB)."
    )

    # Load Block 3 locked hyperparameters for apples-to-apples PCA classification comparison
    b3_comp = json.loads((METRICS_DIR / "model_comparison_v1.json").read_text(encoding="utf-8"))
    b3_params = {
        m: b3_comp["models_validation"][m]["selected_hyperparameters"]
        for m in b3_comp["models_validation"]
    }

    # Build exact same 40,000-row domain-grouped KNN training subset as Block 3
    train_meta_slim = manifest_df.loc[train_mask, ["registrable_domain", "standard_label"]].reset_index(drop=True)
    knn_idx, _ = sample_domain_grouped_training_subset(train_meta_slim, target_rows=40_000, seed=seed)
    del train_meta_slim, manifest_df
    gc.collect()

    # =========================================================================
    # 1. PRINCIPAL COMPONENT ANALYSIS (Experiments A, B, C + Classification)
    # =========================================================================
    print("\n=== [1/5] Running PCA Experiments A (Standard), B (Robust), C (Distribution-Aware) ===")
    pca_t0 = time.perf_counter()
    pca_exps: dict[str, dict[str, Any]] = {}
    evr_csv_rows: list[dict[str, Any]] = []

    for mode in PREPROCESSING_MODES:
        exp = fit_pca_experiment(x_train, x_val, preprocessing_mode=mode, random_state=seed)
        pca_exps[mode] = exp
        kt = exp["components_for_targets"]
        print(
            f"  PCA {mode:20s}: k80={kt['var_80']:2d}, k90={kt['var_90']:2d}, k95={kt['var_95']:2d}, "
            f"kaiser(>1)={exp['kaiser_eigenvalue_ge_1_count']:2d}, "
            f"PC1={exp['explained_variance_ratio'][0]*100:.2f}%, fit={exp['fit_time_seconds']:.2f}s"
        )
        for idx, (evr, cum, eig) in enumerate(
            zip(
                exp["explained_variance_ratio"],
                exp["cumulative_explained_variance"],
                exp["eigenvalues"],
                strict=False,
            ),
            start=1,
        ):
            evr_csv_rows.append(
                {
                    "preprocessing_mode": mode,
                    "pc_index": idx,
                    "principal_component": f"PC{idx}",
                    "eigenvalue": eig,
                    "explained_variance_ratio": evr,
                    "cumulative_explained_variance": cum,
                }
            )

    # Select primary PCA preprocessing mode for detailed loadings, scatter, and classification comparison:
    # Distribution-aware (log1p on skewed counts/lengths + StandardScaler) prevents extreme URL
    # length outliers (max=6089 chars) from distorting principal axes, while StandardScaler is also compared.
    primary_pca_mode = "distribution_aware"
    primary_exp = pca_exps[primary_pca_mode]
    loading_rows = build_loading_table(primary_exp["pca_estimator"], FEATURE_NAMES, top_n_pcs=5)
    x_tr_primary_scaled = primary_exp["preprocessor"].transform(x_train).astype(np.float32)
    corr_rows = compute_feature_component_correlations(
        x_tr_primary_scaled, primary_exp["pca_estimator"], FEATURE_NAMES, top_n_pcs=5
    )
    del x_tr_primary_scaled
    gc.collect()

    # Deterministic domain-aware validation visualization sample (8,000 unique domains, max 1 URL/domain)
    vis_idx, vis_sample_info = sample_domain_aware_indices(
        val_domains, target_rows=8_000, max_per_domain=1, seed=seed
    )
    z_val_vis = primary_exp["z_val"][vis_idx, :3].copy()
    y_val_vis = y_val[vis_idx]
    print(
        f"  PCA validation visualization sample: {vis_sample_info['actual_rows_selected']:,} URLs "
        f"across {vis_sample_info['unique_domains_selected']:,} unique domains."
    )

    # Free large z_val matrices after capturing visualization sample
    z_val_primary_2d = primary_exp["z_val"][:, :2].copy()
    for mode in PREPROCESSING_MODES:
        pca_exps[mode].pop("z_val", None)
    gc.collect()

    print(f"\n=== [2/5] Running PCA vs. Original Classification Comparison ({primary_pca_mode}) ===")
    cls_rows = run_pca_classification_comparison(
        x_train=x_train,
        y_train=y_train,
        x_val=x_val,
        y_val=y_val,
        preprocessing_mode=primary_pca_mode,
        pca_component_targets=primary_exp["components_for_targets"],
        block3_selected_params=b3_params,
        models_to_compare=("logistic_regression", "random_forest", "svm", "knn"),
        knn_train_indices=knn_idx,
        random_state=seed,
        n_jobs=4,
    )

    pca_charts = render_pca_charts(
        pca_experiments=pca_exps,
        primary_mode=primary_pca_mode,
        z_val_vis=z_val_vis,
        y_val_vis=y_val_vis,
        vis_domain_count=vis_sample_info["unique_domains_selected"],
        loading_rows=loading_rows,
        cls_comparison_rows=cls_rows,
        charts_dir=CHARTS_DIR,
    )
    pca_total_sec = round(time.perf_counter() - pca_t0, 2)

    # Save PCA JSON & CSV deliverables
    pca_serializable_exps = {
        mode: {k: v for k, v in exp.items() if k not in ("pipeline", "pca_estimator", "preprocessor", "z_val")}
        for mode, exp in pca_exps.items()
    }
    pca_json = {
        "schema_version": "1.0",
        "generated_at_utc": generated_at,
        "corpus_version": CORPUS_VERSION,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "split_id": split_summary["split_id"],
        "random_seed": seed,
        "primary_preprocessing_mode": primary_pca_mode,
        "feature_treatment_table": get_feature_treatment_table(),
        "experiments": pca_serializable_exps,
        "visualization_sample_info": vis_sample_info,
        "top_loadings_by_pc": summarize_top_loadings_by_pc(loading_rows, top_k=6),
        "top_feature_correlations_pc1_to_pc5": corr_rows[:50],
        "runtime_seconds": pca_total_sec,
        "generated_charts": [Path(c).relative_to(PROJECT_ROOT).as_posix() for c in pca_charts],
    }
    (METRICS_DIR / "pca_analysis_v1.json").write_text(json.dumps(pca_json, indent=2), encoding="utf-8")
    pd.DataFrame(evr_csv_rows).to_csv(METRICS_DIR / "pca_explained_variance_v1.csv", index=False)
    pd.DataFrame(loading_rows).to_csv(METRICS_DIR / "pca_loadings_v1.csv", index=False)
    (METRICS_DIR / "pca_classification_comparison_v1.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "generated_at_utc": generated_at,
                "primary_pca_mode": primary_pca_mode,
                "pca_component_targets": primary_exp["components_for_targets"],
                "comparisons": cls_rows,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    pd.DataFrame(cls_rows).to_csv(METRICS_DIR / "pca_classification_comparison_v1.csv", index=False)
    del pca_exps
    gc.collect()

    # =========================================================================
    # 2. K-MEANS CLUSTERING (Unsupervised, Domain-Aware 30k + MiniBatch 464k)
    # =========================================================================
    print("\n=== [3/5] Running Unsupervised K-Means Clustering Research (K=2..10) ===")
    km_res = run_kmeans_research(
        x_train=x_train,
        train_domains=train_domains,
        y_train=y_train,
        x_val=x_val,
        val_domains=val_domains,
        y_val=y_val,
        val_feats_df=val_feats_df,
        preprocessing_mode="distribution_aware",
        pca_n_components=None,
        exact_sample_rows=30_000,
        k_range=tuple(range(2, 11)),
        random_state=seed,
    )
    val_km_labels = km_res.pop("val_cluster_labels")
    km_charts = render_kmeans_charts(
        k_sweep_exact=km_res["k_sweep_exact"],
        k_sweep_minibatch=km_res["k_sweep_minibatch"],
        selected_k=km_res["k_selection"]["selected_k"],
        z_vis_2d=z_val_primary_2d[vis_idx],
        cluster_vis_labels=val_km_labels[vis_idx],
        cluster_profiles=km_res["selected_k_validation_summary"]["cluster_profiles"],
        charts_dir=CHARTS_DIR,
    )
    km_res["schema_version"] = "1.0"
    km_res["generated_at_utc"] = generated_at
    km_res["generated_charts"] = [Path(c).relative_to(PROJECT_ROOT).as_posix() for c in km_charts]
    (METRICS_DIR / "kmeans_results_v1.json").write_text(json.dumps(km_res, indent=2), encoding="utf-8")
    pd.DataFrame(km_res["k_sweep_exact"] + km_res["k_sweep_minibatch"]).to_csv(
        METRICS_DIR / "kmeans_k_sweep_v1.csv", index=False
    )
    pd.DataFrame(km_res["selected_k_validation_summary"]["cluster_profiles"]).to_csv(
        METRICS_DIR / "kmeans_cluster_profiles_v1.csv", index=False
    )
    del val_km_labels, z_val_primary_2d, val_feats_df
    gc.collect()

    # =========================================================================
    # 3. DBSCAN CLUSTERING (Resource-Safe 5k Pilot -> 10k Scaled Cap)
    # =========================================================================
    print("\n=== [4/5] Running Computationally Safe DBSCAN Research (5k Pilot -> <=10k Cap) ===")
    k80_dist = primary_exp["components_for_targets"]["var_80"]
    db_res = run_dbscan_research(
        x_train=x_train,
        train_domains=train_domains,
        y_train=y_train,
        train_feats_df=train_feats_df,
        initial_sample_rows=5_000,
        expanded_sample_rows=10_000,
        pca_n_components=k80_dist,
        random_state=seed,
    )
    z_db_2d = db_res.pop("z_final_2d")
    db_labels = db_res.pop("final_labels")
    sel_p = db_res["selected_parameters"]
    db_charts = render_dbscan_charts(
        kdist_curves=db_res["k_distance_curves"],
        selected_eps=sel_p["eps"],
        selected_space_label=f"{sel_p['feature_space']} ({sel_p['metric']})",
        z_sample_2d=z_db_2d,
        dbscan_labels=db_labels,
        dbscan_profiles=db_res["final_run_summary"]["cluster_profiles"],
        charts_dir=CHARTS_DIR,
    )
    # Store compact 101-point percentile summaries of k-distance curves in JSON (instead of 5k floats per curve)
    compact_kdist = {
        k: [round(float(np.quantile(v, q)), 5) for q in np.linspace(0, 1, 101)]
        for k, v in db_res["k_distance_curves"].items()
    }
    db_res["k_distance_curves_percentiles_0_to_100"] = compact_kdist
    db_res.pop("k_distance_curves", None)
    db_res["schema_version"] = "1.0"
    db_res["generated_at_utc"] = generated_at
    db_res["generated_charts"] = [Path(c).relative_to(PROJECT_ROOT).as_posix() for c in db_charts]

    (METRICS_DIR / "dbscan_results_v1.json").write_text(json.dumps(db_res, indent=2), encoding="utf-8")
    pd.DataFrame(db_res["parameter_sweep_5k"]).to_csv(METRICS_DIR / "dbscan_sweep_v1.csv", index=False)
    pd.DataFrame(db_res["final_run_summary"]["cluster_profiles"]).to_csv(
        METRICS_DIR / "dbscan_cluster_profiles_v1.csv", index=False
    )
    del x_train, x_val, train_feats_df, z_db_2d, db_labels
    gc.collect()

    # =========================================================================
    # 4. SUPPLEMENTARY CYBERSECURITY REGRESSION RESEARCH (UCI RT-IoT2022)
    # =========================================================================
    print("\n=== [5/5] Running Supplementary Regression Research (UCI RT-IoT2022) ===")
    reg_res = run_regression_research(seed=seed)
    reg_charts = render_regression_charts(reg_res, charts_dir=CHARTS_DIR)
    reg_res.pop("_plot_payload", None)
    reg_res["generated_at_utc"] = generated_at
    reg_res["generated_charts"] = [Path(c).relative_to(PROJECT_ROOT).as_posix() for c in reg_charts]

    (REGRESSION_LAB_DIR / "regression_dataset_audit_v1.json").write_text(
        json.dumps(reg_res["dataset_audit"], indent=2), encoding="utf-8"
    )
    (REGRESSION_LAB_DIR / "regression_results_v1.json").write_text(
        json.dumps(reg_res, indent=2), encoding="utf-8"
    )
    reg_comp_rows = [
        {
            "model_name": mname,
            "n_input_columns": info["n_input_columns"],
            "fit_time_seconds": info["fit_time_seconds"],
            "val_mae": info["val_metrics"]["mae"],
            "val_mse": info["val_metrics"]["mse"],
            "val_rmse": info["val_metrics"]["rmse"],
            "val_r2": info["val_metrics"]["r2"],
            "test_mae": info["test_metrics"]["mae"],
            "test_mse": info["test_metrics"]["mse"],
            "test_rmse": info["test_metrics"]["rmse"],
            "test_r2": info["test_metrics"]["r2"],
            "test_pct_within_0_5_log10": info["test_metrics"]["pct_within_0_5_log10"],
            "test_pct_within_1_0_log10": info["test_metrics"]["pct_within_1_0_log10"],
        }
        for mname, info in reg_res["models"].items()
    ]
    pd.DataFrame(reg_comp_rows).to_csv(REGRESSION_LAB_DIR / "regression_model_comparison_v1.csv", index=False)
    pd.DataFrame(reg_res["coefficients"]).to_csv(REGRESSION_LAB_DIR / "regression_coefficients_v1.csv", index=False)
    pd.DataFrame(reg_res["test_attack_type_residuals"]).to_csv(
        REGRESSION_LAB_DIR / "regression_attack_residuals_v1.csv", index=False
    )

    # Final immutability verification of Block 3 artifacts & splits
    hashes_after = _snapshot_immutable_hashes()
    if hashes_before != hashes_after:
        raise RuntimeError(f"IMMUTABILITY VIOLATION: Hashes changed during Block 4! {hashes_before} vs {hashes_after}")

    total_sec = round(time.perf_counter() - overall_t0, 2)
    print(f"\nALL BLOCK 4 RESEARCH EXPERIMENTS COMPLETED CLEANLY IN {total_sec:.1f}s!")
    print("Immutability verification: 0 Block 2/3 datasets, splits, or model artifacts modified.")


if __name__ == "__main__":
    main()
