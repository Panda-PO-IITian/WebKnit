"""Unsupervised K-Means clustering research module for WebKnit Block 4.

Strict unsupervised discipline:
    * Class labels ``y`` are NEVER passed to ``KMeans.fit`` or ``MiniBatchKMeans.fit``.
    * All preprocessing (scaling and optional PCA projection) is fit strictly on
      the training partition.
    * Evaluates K = 2..10 using internal metrics (inertia/elbow, Silhouette,
      Davies-Bouldin, Calinski-Harabasz) across both exact K-Means on a domain-aware
      30,000-domain sample and MiniBatchKMeans on the full 463,898-row training set.
"""

from __future__ import annotations

import gc
import time
from typing import Any

import numpy as np
import pandas as pd
import psutil
from sklearn.cluster import KMeans, MiniBatchKMeans
from sklearn.decomposition import PCA

from ml.clustering.cluster_analysis import profile_clusters
from ml.clustering.clustering_metrics import (
    compute_internal_clustering_metrics,
    compute_posthoc_label_diagnostics,
)
from ml.clustering.sampling import sample_domain_aware_indices
from ml.dimensionality_reduction.pca_pipeline import build_pca_preprocessing_pipeline


def _rss_mb() -> float:
    return round(psutil.Process().memory_info().rss / (1024 * 1024), 2)


def _select_representative_k(k_sweep: list[dict[str, Any]]) -> dict[str, Any]:
    """Select representative K >= 3 from internal clustering metrics (avoiding trivial binary K=2).

    Evaluates standardized composite rank of Silhouette (higher), Davies-Bouldin
    (lower), and relative inertia reduction across K in [3, 10] while transparently
    recording the unconstrained Silhouette-maximizing K as well.
    """
    valid = [r for r in k_sweep if r["silhouette_score"] is not None]
    best_sil_all = max(valid, key=lambda r: r["silhouette_score"])
    k_ge_3 = [r for r in valid if r["k"] >= 3]
    best_sil_ge3 = max(k_ge_3, key=lambda r: r["silhouette_score"])

    # Rank-based internal quality score over K >= 3 combining Silhouette (higher) + DBI (lower)
    sil_vals = np.array([r["silhouette_score"] for r in k_ge_3], dtype=np.float64)
    dbi_vals = np.array([r["davies_bouldin_index"] for r in k_ge_3], dtype=np.float64)
    sil_norm = (sil_vals - sil_vals.min()) / max(sil_vals.max() - sil_vals.min(), 1e-9)
    dbi_norm = (dbi_vals.max() - dbi_vals) / max(dbi_vals.max() - dbi_vals.min(), 1e-9)
    comp = 0.6 * sil_norm + 0.4 * dbi_norm
    chosen_row = k_ge_3[int(np.argmax(comp))]

    return {
        "selected_k": int(chosen_row["k"]),
        "max_silhouette_k_overall": int(best_sil_all["k"]),
        "max_silhouette_score_overall": best_sil_all["silhouette_score"],
        "max_silhouette_k_ge_3": int(best_sil_ge3["k"]),
        "selection_rationale": (
            f"Selected K={chosen_row['k']} strictly from internal clustering quality over K=3..10 "
            f"(Silhouette={chosen_row['silhouette_score']:.4f}, DBI={chosen_row['davies_bouldin_index']:.4f}, "
            f"CH={chosen_row['calinski_harabasz_score']:.1f}) to capture structural URL regimes without "
            f"forcing K=2 merely because phishing labels are binary."
        ),
    }


def run_kmeans_research(
    x_train: np.ndarray,
    train_domains: pd.Series | np.ndarray,
    y_train: np.ndarray,
    x_val: np.ndarray,
    val_domains: pd.Series | np.ndarray,
    y_val: np.ndarray,
    val_feats_df: pd.DataFrame,
    *,
    preprocessing_mode: str = "distribution_aware",
    pca_n_components: int | None = None,
    exact_sample_rows: int = 30_000,
    k_range: tuple[int, ...] = tuple(range(2, 11)),
    random_state: int = 42,
) -> dict[str, Any]:
    """Execute complete unsupervised K-Means research on training data and project validation URLs."""
    t_total = time.perf_counter()
    rss_start = _rss_mb()

    # 1. Fit preprocessing (and optional PCA) strictly on training data WITHOUT labels
    prep = build_pca_preprocessing_pipeline(preprocessing_mode)
    x_tr_scaled = prep.fit_transform(x_train).astype(np.float32)
    x_va_scaled = prep.transform(x_val).astype(np.float32)

    pca_obj: PCA | None = None
    if pca_n_components is not None:
        pca_obj = PCA(n_components=int(pca_n_components), svd_solver="full", random_state=random_state)
        x_tr_space = pca_obj.fit_transform(x_tr_scaled).astype(np.float32)
        x_va_space = pca_obj.transform(x_va_scaled).astype(np.float32)
        space_desc = f"{preprocessing_mode}_pca_{pca_n_components}d"
    else:
        x_tr_space = x_tr_scaled
        x_va_space = x_va_scaled
        space_desc = f"{preprocessing_mode}_36d"

    # 2. Deterministic domain-aware sample (max 1 URL per domain) for controlled exact K-Means
    sample_idx, sample_info = sample_domain_aware_indices(
        train_domains, target_rows=exact_sample_rows, max_per_domain=1, seed=random_state
    )
    x_tr_sample = x_tr_space[sample_idx]
    y_tr_sample = y_train[sample_idx]

    # 3. Sweep K = 2..10 for Exact KMeans (30k unique domains) AND MiniBatchKMeans (full 463.9k train)
    exact_sweep: list[dict[str, Any]] = []
    minibatch_sweep: list[dict[str, Any]] = []
    exact_models: dict[int, KMeans] = {}

    for k in k_range:
        t0 = time.perf_counter()
        km = KMeans(n_clusters=k, n_init=10, max_iter=300, random_state=random_state)
        km_labels = km.fit_predict(x_tr_sample)  # strictly unsupervised: no y!
        fit_sec = time.perf_counter() - t0
        im = compute_internal_clustering_metrics(
            x_tr_sample, km_labels, exclude_noise=False, silhouette_sample_size=8_000, random_state=random_state
        )
        posthoc = compute_posthoc_label_diagnostics(y_tr_sample, km_labels)
        exact_sweep.append(
            {
                "algorithm": "KMeans_exact",
                "feature_space": space_desc,
                "k": int(k),
                "n_rows_fit": int(len(x_tr_sample)),
                "inertia": round(float(km.inertia_), 2),
                "n_iter": int(km.n_iter_),
                "fit_time_seconds": round(fit_sec, 4),
                "silhouette_score": im["silhouette_score"],
                "davies_bouldin_index": im["davies_bouldin_index"],
                "calinski_harabasz_score": im["calinski_harabasz_score"],
                "posthoc_ari_train_sample": posthoc["ari_all"],
                "posthoc_nmi_train_sample": posthoc["nmi_all"],
            }
        )
        exact_models[k] = km

        # Full-corpus MiniBatchKMeans scalability check
        t1 = time.perf_counter()
        mbk = MiniBatchKMeans(
            n_clusters=k, batch_size=4096, n_init=10, max_iter=200, random_state=random_state
        )
        mb_labels = mbk.fit_predict(x_tr_space)  # strictly unsupervised: no y!
        mb_sec = time.perf_counter() - t1
        mb_im = compute_internal_clustering_metrics(
            x_tr_space, mb_labels, exclude_noise=False, silhouette_sample_size=8_000, random_state=random_state
        )
        mb_posthoc = compute_posthoc_label_diagnostics(y_train, mb_labels)
        minibatch_sweep.append(
            {
                "algorithm": "MiniBatchKMeans_full_train",
                "feature_space": space_desc,
                "k": int(k),
                "n_rows_fit": int(len(x_tr_space)),
                "inertia": round(float(mbk.inertia_), 2),
                "n_iter": int(mbk.n_iter_),
                "fit_time_seconds": round(mb_sec, 4),
                "silhouette_score": mb_im["silhouette_score"],
                "davies_bouldin_index": mb_im["davies_bouldin_index"],
                "calinski_harabasz_score": mb_im["calinski_harabasz_score"],
                "posthoc_ari_full_train": mb_posthoc["ari_all"],
                "posthoc_nmi_full_train": mb_posthoc["nmi_all"],
            }
        )
        del mbk
        print(
            f"  K-Means K={k:2d} ({space_desc}): "
            f"Exact(30k) sil={im['silhouette_score']:.4f} dbi={im['davies_bouldin_index']:.3f} ({fit_sec:.2f}s) | "
            f"MiniBatch(464k) sil={mb_im['silhouette_score']:.4f} ({mb_sec:.2f}s)"
        )

    # 4. Select representative K strictly from internal metrics and project locked validation split
    selection = _select_representative_k(exact_sweep)
    sel_k = selection["selected_k"]
    selected_km = exact_models[sel_k]

    t_val = time.perf_counter()
    val_cluster_labels = selected_km.predict(x_va_space).astype(np.int32)
    val_pred_sec = time.perf_counter() - t_val

    val_internal = compute_internal_clustering_metrics(
        x_va_space, val_cluster_labels, exclude_noise=False, silhouette_sample_size=8_000, random_state=random_state
    )
    val_posthoc = compute_posthoc_label_diagnostics(y_val, val_cluster_labels)
    val_profiles = profile_clusters(val_cluster_labels, val_domains, y_val, val_feats_df)

    # Also compare scaled 36D vs PCA-90% at selected K if not already PCA
    pca_space_comparison: dict[str, Any] | None = None
    if pca_n_components is None:
        pca_cmp = PCA(n_components=0.90, svd_solver="full", random_state=random_state)
        z_tr_cmp = pca_cmp.fit_transform(x_tr_sample).astype(np.float32)
        t_c = time.perf_counter()
        km_cmp = KMeans(n_clusters=sel_k, n_init=10, max_iter=300, random_state=random_state)
        lbl_cmp = km_cmp.fit_predict(z_tr_cmp)
        c_sec = time.perf_counter() - t_c
        im_cmp = compute_internal_clustering_metrics(
            z_tr_cmp, lbl_cmp, exclude_noise=False, silhouette_sample_size=8_000, random_state=random_state
        )
        ph_cmp = compute_posthoc_label_diagnostics(y_tr_sample, lbl_cmp)
        pca_space_comparison = {
            "pca_components_90pct": int(pca_cmp.n_components_),
            "k": sel_k,
            "fit_time_seconds": round(c_sec, 4),
            "silhouette_score": im_cmp["silhouette_score"],
            "davies_bouldin_index": im_cmp["davies_bouldin_index"],
            "calinski_harabasz_score": im_cmp["calinski_harabasz_score"],
            "posthoc_ari_train_sample": ph_cmp["ari_all"],
            "posthoc_nmi_train_sample": ph_cmp["nmi_all"],
        }

    rss_end = _rss_mb()
    del exact_models, x_tr_scaled, x_va_scaled
    gc.collect()

    return {
        "feature_space": space_desc,
        "preprocessing_mode": preprocessing_mode,
        "random_state": int(random_state),
        "exact_sample_info": sample_info,
        "k_selection": selection,
        "k_sweep_exact": exact_sweep,
        "k_sweep_minibatch": minibatch_sweep,
        "pca_90pct_space_comparison": pca_space_comparison,
        "selected_k_validation_summary": {
            "selected_k": sel_k,
            "val_rows_projected": int(len(x_val)),
            "val_predict_time_seconds": round(val_pred_sec, 4),
            "internal_metrics": val_internal,
            "posthoc_label_diagnostics": val_posthoc,
            "cluster_profiles": val_profiles,
        },
        "runtime_seconds": round(time.perf_counter() - t_total, 3),
        "rss_start_mb": rss_start,
        "rss_end_mb": rss_end,
        "val_cluster_labels": val_cluster_labels,
    }
