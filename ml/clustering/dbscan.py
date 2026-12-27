"""Computationally safe, unsupervised DBSCAN density-clustering research module.

Resource & scientific guardrails:
    * Hard upper cap ``MAX_DBSCAN_ROWS = 10_000`` prevents unbounded O(n^2) memory
      explosion on the 7.33 GB RAM host.
    * Starts with a deterministic domain-aware sample of 5,000 unique-domain
      training URLs; scales to 10,000 ONLY if measured runtime and RSS memory
      remain strictly within safe bounds.
    * Uses k-distance curves (NearestNeighbors) to derive data-driven ``eps``
      candidates instead of blind brute-force grids.
    * Compares full StandardScaler (36D) vs PCA-reduced spaces (both Euclidean
      and Cosine metrics), honestly recording degenerate single-cluster or
      all-noise outcomes whenever they occur.
"""

from __future__ import annotations

import gc
import time
from typing import Any

import numpy as np
import pandas as pd
import psutil
from sklearn.cluster import DBSCAN
from sklearn.decomposition import PCA
from sklearn.neighbors import NearestNeighbors

from ml.clustering.cluster_analysis import profile_clusters
from ml.clustering.clustering_metrics import (
    compute_internal_clustering_metrics,
    compute_posthoc_label_diagnostics,
)
from ml.clustering.sampling import sample_domain_aware_indices
from ml.dimensionality_reduction.pca_pipeline import build_pca_preprocessing_pipeline

MAX_DBSCAN_ROWS = 10_000
SAFE_RSS_LIMIT_MB = 2_800.0


def _rss_mb() -> float:
    return round(psutil.Process().memory_info().rss / (1024 * 1024), 2)


def compute_k_distances(
    x_space: np.ndarray,
    k: int,
    metric: str = "euclidean",
) -> np.ndarray:
    """Compute sorted k-th nearest-neighbor distances for DBSCAN ``eps`` selection."""
    nn = NearestNeighbors(n_neighbors=int(k), metric=metric, n_jobs=4)
    nn.fit(x_space)
    dists, _ = nn.kneighbors(x_space)
    kth = np.sort(dists[:, -1].astype(np.float64))
    return kth


def run_dbscan_research(
    x_train: np.ndarray,
    train_domains: pd.Series | np.ndarray,
    y_train: np.ndarray,
    train_feats_df: pd.DataFrame,
    *,
    initial_sample_rows: int = 5_000,
    expanded_sample_rows: int = 10_000,
    pca_n_components: int = 10,
    random_state: int = 42,
) -> dict[str, Any]:
    """Run controlled, resource-safe DBSCAN investigation strictly on training data."""
    if initial_sample_rows > MAX_DBSCAN_ROWS or expanded_sample_rows > MAX_DBSCAN_ROWS:
        raise ValueError(f"DBSCAN sample sizes must not exceed MAX_DBSCAN_ROWS={MAX_DBSCAN_ROWS}")

    t_total = time.perf_counter()
    rss_start = _rss_mb()

    # Fit StandardScaler and Distribution-Aware + PCA strictly on FULL train (unsupervised)
    prep_std = build_pca_preprocessing_pipeline("standard_scaled")
    prep_std.fit(x_train)

    prep_dist = build_pca_preprocessing_pipeline("distribution_aware")
    x_tr_dist_full = prep_dist.fit_transform(x_train).astype(np.float32)
    pca_full = PCA(n_components=int(pca_n_components), svd_solver="full", random_state=random_state)
    pca_full.fit(x_tr_dist_full)
    del x_tr_dist_full
    gc.collect()

    # Step 1: Start strictly with 5,000 unique-domain sample for safety & parameter exploration
    idx_5k, sample_info_5k = sample_domain_aware_indices(
        train_domains, target_rows=initial_sample_rows, max_per_domain=1, seed=random_state
    )
    x_5k_raw = x_train[idx_5k]
    y_5k = y_train[idx_5k]

    spaces_5k: dict[str, np.ndarray] = {
        "standard_36d": prep_std.transform(x_5k_raw).astype(np.float32),
        f"dist_aware_pca_{pca_n_components}d": pca_full.transform(
            prep_dist.transform(x_5k_raw).astype(np.float32)
        ).astype(np.float32),
    }

    # Compute k-distance curves for eps selection across spaces and min_samples
    kdist_curves: dict[str, list[float]] = {}
    sweep_rows: list[dict[str, Any]] = []

    configs = [
        ("standard_36d", "euclidean", 15, (0.65, 0.78, 0.88)),
        ("standard_36d", "euclidean", 30, (0.70, 0.82, 0.90)),
        (f"dist_aware_pca_{pca_n_components}d", "euclidean", 15, (0.60, 0.72, 0.82, 0.90)),
        (f"dist_aware_pca_{pca_n_components}d", "euclidean", 30, (0.65, 0.78, 0.88)),
        (f"dist_aware_pca_{pca_n_components}d", "cosine", 20, (0.55, 0.70, 0.82)),
    ]

    for space_name, metric, min_samples, pcts in configs:
        x_sp = spaces_5k[space_name]
        kth = compute_k_distances(x_sp, k=min_samples, metric=metric)
        curve_key = f"{space_name} | {metric} | k={min_samples}"
        kdist_curves[curve_key] = [round(float(v), 5) for v in kth]

        for q in pcts:
            eps = round(float(np.quantile(kth, q)), 4)
            if eps <= 0:
                continue
            t0 = time.perf_counter()
            db = DBSCAN(eps=eps, min_samples=min_samples, metric=metric, n_jobs=4)
            labels = db.fit_predict(x_sp)  # strictly unsupervised: zero y!
            fit_sec = time.perf_counter() - t0
            rss_now = _rss_mb()

            im = compute_internal_clustering_metrics(
                x_sp, labels, exclude_noise=True, silhouette_sample_size=5_000, metric=metric, random_state=random_state
            )
            posthoc = compute_posthoc_label_diagnostics(y_5k, labels)

            cluster_counts = {
                int(c): int((labels == c).sum()) for c in sorted(set(int(x) for x in labels)) if c != -1
            }
            largest_share = (
                round((max(cluster_counts.values()) / len(labels)) * 100.0, 2)
                if cluster_counts
                else 0.0
            )
            row = {
                "stage": "pilot_5k",
                "sample_size": int(len(x_sp)),
                "feature_space": space_name,
                "metric": metric,
                "min_samples": int(min_samples),
                "kdist_quantile": q,
                "eps": eps,
                "n_clusters": im["n_clusters"],
                "n_noise": im["n_noise"],
                "noise_pct": im["noise_pct"],
                "largest_cluster_pct": largest_share,
                "metrics_valid": im["metrics_valid"],
                "status_note": im["status_note"],
                "silhouette_non_noise": im["silhouette_score"],
                "davies_bouldin_non_noise": im["davies_bouldin_index"],
                "calinski_harabasz_non_noise": im["calinski_harabasz_score"],
                "posthoc_ari_all": posthoc["ari_all"],
                "posthoc_nmi_all": posthoc["nmi_all"],
                "fit_time_seconds": round(fit_sec, 4),
                "rss_mb": rss_now,
            }
            sweep_rows.append(row)
            print(
                f"  DBSCAN 5k | {space_name:18s} {metric:9s} ms={min_samples:2d} eps={eps:6.3f}: "
                f"clusters={im['n_clusters']:2d} noise={im['noise_pct']:5.1f}% "
                f"sil={im['silhouette_score']} ({fit_sec:.2f}s, {rss_now:.0f}MB)"
            )

    # Select best scientifically non-degenerate experimental configuration strictly by internal criteria:
    # must have >= 2 clusters, noise between 2% and 45%, and largest cluster < 92% (if available)
    non_degenerate = [
        r
        for r in sweep_rows
        if r["metrics_valid"] and 2.0 <= r["noise_pct"] <= 45.0 and r["largest_cluster_pct"] < 92.0
    ]
    if not non_degenerate:
        non_degenerate = [r for r in sweep_rows if r["metrics_valid"]]
    selected_pilot = (
        max(non_degenerate, key=lambda r: (r["silhouette_non_noise"] or -1.0, -abs(r["noise_pct"] - 15.0)))
        if non_degenerate
        else sweep_rows[0]
    )

    # Step 2: Check hardware headroom and safely scale selected config to 10,000 unique domains
    rss_check = _rss_mb()
    scale_safe = (
        expanded_sample_rows > initial_sample_rows
        and rss_check < SAFE_RSS_LIMIT_MB
        and selected_pilot["fit_time_seconds"] < 15.0
    )

    if scale_safe:
        idx_final, sample_info_final = sample_domain_aware_indices(
            train_domains, target_rows=expanded_sample_rows, max_per_domain=1, seed=random_state
        )
        final_stage = "scaled_10k"
    else:
        idx_final, sample_info_final = idx_5k, sample_info_5k
        final_stage = "kept_5k_due_to_resource_guard"

    x_fin_raw = x_train[idx_final]
    y_fin = y_train[idx_final]
    doms_fin = np.asarray(train_domains, dtype=object)[idx_final]
    feats_fin_df = train_feats_df.iloc[idx_final].reset_index(drop=True)

    sel_space = selected_pilot["feature_space"]
    sel_metric = selected_pilot["metric"]
    sel_ms = int(selected_pilot["min_samples"])
    sel_eps = float(selected_pilot["eps"])

    if sel_space == "standard_36d":
        x_fin_space = prep_std.transform(x_fin_raw).astype(np.float32)
    else:
        x_fin_space = pca_full.transform(prep_dist.transform(x_fin_raw).astype(np.float32)).astype(np.float32)

    # Also compute 2D PCA coordinates strictly for visualization of the final DBSCAN sample
    z_fin_2d = pca_full.transform(prep_dist.transform(x_fin_raw).astype(np.float32))[:, :2].astype(np.float32)

    t_fin = time.perf_counter()
    db_final = DBSCAN(eps=sel_eps, min_samples=sel_ms, metric=sel_metric, n_jobs=4)
    final_labels = db_final.fit_predict(x_fin_space).astype(np.int32)
    fin_sec = time.perf_counter() - t_fin

    final_internal = compute_internal_clustering_metrics(
        x_fin_space,
        final_labels,
        exclude_noise=True,
        silhouette_sample_size=8_000,
        metric=sel_metric,
        random_state=random_state,
    )
    final_posthoc = compute_posthoc_label_diagnostics(y_fin, final_labels)
    final_profiles = profile_clusters(final_labels, doms_fin, y_fin, feats_fin_df)

    # Compare noise vs non-noise structural averages transparently
    noise_mask = final_labels == -1
    non_noise_mask = ~noise_mask
    noise_comparison: dict[str, Any] = {
        "noise_count": int(noise_mask.sum()),
        "noise_pct": round(float(noise_mask.mean()) * 100.0, 3),
        "noise_phishing_pct": round(float(y_fin[noise_mask].mean()) * 100.0, 2) if noise_mask.any() else None,
        "noise_legitimate_pct": round(float((y_fin[noise_mask] == 0).mean()) * 100.0, 2) if noise_mask.any() else None,
        "clustered_phishing_pct": round(float(y_fin[non_noise_mask].mean()) * 100.0, 2) if non_noise_mask.any() else None,
        "interpretation_note": (
            "DBSCAN noise points (-1) represent structurally isolated/atypical URLs (extreme lengths, "
            "heavy encoding, rare ports, unusual subdomain or digit densities) and contain BOTH legitimate "
            "and phishing URLs — noise is NOT synonymous with phishing."
        ),
    }

    rss_end = _rss_mb()
    gc.collect()

    return {
        "hard_sample_cap": MAX_DBSCAN_ROWS,
        "pilot_sample_info": sample_info_5k,
        "final_stage": final_stage,
        "final_sample_info": sample_info_final,
        "selected_parameters": {
            "feature_space": sel_space,
            "metric": sel_metric,
            "min_samples": sel_ms,
            "eps": sel_eps,
            "kdist_quantile_from_pilot": selected_pilot["kdist_quantile"],
        },
        "k_distance_curves": kdist_curves,
        "parameter_sweep_5k": sweep_rows,
        "final_run_summary": {
            "sample_size": int(len(x_fin_space)),
            "fit_time_seconds": round(fin_sec, 4),
            "internal_metrics": final_internal,
            "posthoc_label_diagnostics": final_posthoc,
            "noise_vs_clustered_analysis": noise_comparison,
            "cluster_profiles": final_profiles,
        },
        "runtime_seconds": round(time.perf_counter() - t_total, 3),
        "rss_start_mb": rss_start,
        "rss_end_mb": rss_end,
        "z_final_2d": z_fin_2d,
        "final_labels": final_labels,
    }
