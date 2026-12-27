"""PCA loading interpretation, feature-component correlations, and classification comparison."""

from __future__ import annotations

import gc
import time
from typing import Any

import numpy as np
import pandas as pd
import psutil
from sklearn.decomposition import PCA

from ml.dimensionality_reduction.pca_pipeline import build_pca_classification_pipeline
from ml.evaluation.classification_metrics import (
    compute_binary_classification_metrics,
    get_positive_scores,
    measure_prediction_latency,
)
from ml.evaluation.threshold_analysis import select_operating_threshold, sweep_thresholds
from ml.features.feature_schema import FEATURE_BY_NAME, FEATURE_NAMES
from ml.preprocessing.pipelines import build_model_pipeline


def _rss_mb() -> float:
    return round(psutil.Process().memory_info().rss / (1024 * 1024), 2)


def build_loading_table(
    pca: PCA,
    feature_names: tuple[str, ...] = FEATURE_NAMES,
    top_n_pcs: int = 5,
) -> list[dict[str, Any]]:
    """Build the complete principal-component loading table for PC1..PC{top_n_pcs}.

    Note:
        Component signs are mathematically arbitrary (multiplying an eigenvector by -1
        leaves variance preserved unchanged). Loadings quantify contribution to an
        unsupervised direction of variance, NOT direct phishing causation.
    """
    n_pcs = min(top_n_pcs, pca.components_.shape[0])
    rows: list[dict[str, Any]] = []
    for pc_idx in range(n_pcs):
        evr = float(pca.explained_variance_ratio_[pc_idx])
        eig = float(pca.explained_variance_[pc_idx])
        vec = pca.components_[pc_idx]
        for feat_idx, feat_name in enumerate(feature_names):
            loading = float(vec[feat_idx])
            rows.append(
                {
                    "principal_component": f"PC{pc_idx + 1}",
                    "pc_index": pc_idx + 1,
                    "pc_explained_variance_ratio": round(evr, 6),
                    "pc_eigenvalue": round(eig, 6),
                    "original_feature": feat_name,
                    "feature_group": FEATURE_BY_NAME[feat_name].group,
                    "loading": round(loading, 6),
                    "abs_loading": round(abs(loading), 6),
                    "squared_loading_share": round(loading * loading, 6),
                }
            )
    rows.sort(key=lambda r: (r["pc_index"], -r["abs_loading"]))
    return rows


def compute_feature_component_correlations(
    x_scaled_train: np.ndarray,
    pca: PCA,
    feature_names: tuple[str, ...] = FEATURE_NAMES,
    top_n_pcs: int = 5,
) -> list[dict[str, Any]]:
    """Compute exact Pearson correlation between each scaled original feature and PC1..PC{top_n_pcs}.

    For standardized variables (unit variance), correlation equals ``loading * sqrt(eigenvalue)``.
    Computing directly on ``x_scaled_train`` works cleanly for RobustScaler as well.
    """
    n_pcs = min(top_n_pcs, pca.components_.shape[0])
    # Exact analytic correlation via covariance between standardized/scaled columns and PCs
    # Avoid copying huge projected matrices by computing on a large deterministic slice if needed
    n_rows = len(x_scaled_train)
    if n_rows > 100_000:
        rng = np.random.default_rng(42)
        idx = rng.choice(n_rows, size=100_000, replace=False)
        x_sub = x_scaled_train[idx]
    else:
        x_sub = x_scaled_train

    z_sub = pca.transform(x_sub)[:, :n_pcs]
    x_std = np.std(x_sub, axis=0)
    z_std = np.std(z_sub, axis=0)
    x_centered = x_sub - np.mean(x_sub, axis=0)
    z_centered = z_sub - np.mean(z_sub, axis=0)
    cov = (x_centered.T @ z_centered) / max(len(x_sub) - 1, 1)

    rows: list[dict[str, Any]] = []
    for pc_idx in range(n_pcs):
        for feat_idx, feat_name in enumerate(feature_names):
            denom = float(x_std[feat_idx] * z_std[pc_idx])
            corr = float(cov[feat_idx, pc_idx] / denom) if denom > 1e-12 else 0.0
            corr = max(-1.0, min(1.0, corr))
            rows.append(
                {
                    "principal_component": f"PC{pc_idx + 1}",
                    "original_feature": feat_name,
                    "feature_group": FEATURE_BY_NAME[feat_name].group,
                    "correlation_with_pc": round(corr, 6),
                    "abs_correlation": round(abs(corr), 6),
                }
            )
    rows.sort(key=lambda r: (int(r["principal_component"][2:]), -r["abs_correlation"]))
    return rows


def run_pca_classification_comparison(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    preprocessing_mode: str,
    pca_component_targets: dict[str, int],
    block3_selected_params: dict[str, dict[str, Any]],
    models_to_compare: tuple[str, ...] = ("logistic_regression", "random_forest", "svm", "knn"),
    knn_train_indices: np.ndarray | None = None,
    random_state: int = 42,
    n_jobs: int = 4,
) -> list[dict[str, Any]]:
    """Compare original 36-feature pipelines against PCA (80%/90%/95% variance) strictly on train/val.

    Uses Block 3's locked model hyperparameters for apples-to-apples comparison,
    fits every pipeline exclusively on ``train``, and evaluates exclusively on
    ``val`` without touching held-out test or external benchmarks.
    """
    feature_configs: list[tuple[str, int | None]] = [("original_36", None)]
    for target_key in ("var_80", "var_90", "var_95"):
        if target_key in pca_component_targets:
            feature_configs.append((f"pca_{target_key}", int(pca_component_targets[target_key])))

    results: list[dict[str, Any]] = []
    for model_name in models_to_compare:
        params = block3_selected_params.get(model_name, {})
        if model_name == "knn" and knn_train_indices is not None:
            xm_tr = x_train[knn_train_indices]
            ym_tr = y_train[knn_train_indices]
            subset_note = f"domain_grouped_{len(knn_train_indices)}"
        else:
            xm_tr = x_train
            ym_tr = y_train
            subset_note = "full_train"

        for cfg_name, n_comp in feature_configs:
            rss_before = _rss_mb()
            t0 = time.perf_counter()
            if n_comp is None:
                pipe = build_model_pipeline(
                    model_name, params=params, random_state=random_state, n_jobs=n_jobs
                )
                effective_dims = int(x_train.shape[1])
            else:
                pipe = build_pca_classification_pipeline(
                    model_name=model_name,
                    preprocessing_mode=preprocessing_mode,
                    n_components=n_comp,
                    params=params,
                    random_state=random_state,
                    n_jobs=n_jobs,
                )
                effective_dims = int(n_comp)

            pipe.fit(xm_tr, ym_tr)
            fit_sec = time.perf_counter() - t0
            rss_after = _rss_mb()

            t_pred = time.perf_counter()
            val_scores, score_type = get_positive_scores(pipe, x_val)
            full_val_pred_sec = time.perf_counter() - t_pred

            # Evaluate at validation-tuned operating threshold (same policy as Block 3: max F1, FPR <= 5%)
            sweep_rows = sweep_thresholds(y_val, val_scores, score_type=score_type)
            thr_info = select_operating_threshold(sweep_rows, score_type=score_type)
            sel_thr = float(thr_info["selected_threshold"])
            val_preds = (val_scores >= sel_thr).astype(np.int32)
            metrics = compute_binary_classification_metrics(
                y_val, val_preds, val_scores, score_type=score_type
            )

            default_thr = 0.5 if score_type == "probability" else 0.0
            def_preds = (val_scores >= default_thr).astype(np.int32)
            def_metrics = compute_binary_classification_metrics(
                y_val, def_preds, val_scores, score_type=score_type
            )

            latency = measure_prediction_latency(
                pipe, x_val, single_repeats=30, batch_sample_size=10_000
            )

            row = {
                "model_name": model_name,
                "feature_representation": cfg_name,
                "preprocessing_mode": "block3_native" if n_comp is None else preprocessing_mode,
                "n_components": effective_dims,
                "training_rows": int(len(xm_tr)),
                "training_coverage": subset_note,
                "score_type": score_type,
                "val_selected_threshold": sel_thr,
                "val_accuracy": metrics["accuracy"],
                "val_precision": metrics["precision"],
                "val_recall": metrics["recall"],
                "val_f1": metrics["f1_score"],
                "val_specificity": metrics["specificity"],
                "val_fpr": metrics["false_positive_rate"],
                "val_roc_auc": metrics["roc_auc"],
                "val_pr_auc": metrics["pr_auc"],
                "val_default_f1": def_metrics["f1_score"],
                "val_default_fpr": def_metrics["false_positive_rate"],
                "fit_time_seconds": round(fit_sec, 4),
                "full_val_predict_seconds": round(full_val_pred_sec, 4),
                "single_url_latency_ms": latency["single_url_latency_ms"],
                "batch_latency_ms_per_1000_urls": latency["batch_latency_ms_per_1000_urls"],
                "rss_before_mb": rss_before,
                "rss_after_mb": rss_after,
            }
            results.append(row)
            print(
                f"  PCA-CLS {model_name:19s} | {cfg_name:12s} (d={effective_dims:2d}): "
                f"val_PR={row['val_pr_auc']:.4f} val_ROC={row['val_roc_auc']:.4f} "
                f"val_F1={row['val_f1']:.4f} val_FPR={row['val_fpr']:.4f} "
                f"fit={fit_sec:.2f}s pred={full_val_pred_sec:.2f}s"
            )
            del pipe
            gc.collect()

    return results


def summarize_top_loadings_by_pc(loading_rows: list[dict[str, Any]], top_k: int = 5) -> dict[str, list[dict[str, Any]]]:
    """Group top-k original feature contributors for each principal component."""
    df = pd.DataFrame(loading_rows)
    out: dict[str, list[dict[str, Any]]] = {}
    for pc, sub in df.groupby("principal_component", sort=False):
        out[str(pc)] = sub.sort_values("abs_loading", ascending=False).head(top_k).to_dict(orient="records")
    return out
