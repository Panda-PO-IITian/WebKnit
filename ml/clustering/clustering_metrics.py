"""Internal clustering quality metrics and strictly post-hoc external diagnostics.

Safety rules enforced:
    * Internal metrics (Silhouette, Davies-Bouldin, Calinski-Harabasz) are computed
      ONLY when mathematically well-defined (>= 2 non-noise clusters, >= 2 non-noise
      points per cluster / total points > cluster count). Degenerate clusterings
      (e.g., all noise or 1 cluster) return ``None`` with an explicit status note.
    * External label-comparison metrics (ARI, NMI) are STRICTLY post-hoc diagnostics
      evaluated AFTER unsupervised clustering completes — never used to fit models.
"""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    adjusted_rand_score,
    calinski_harabasz_score,
    davies_bouldin_score,
    normalized_mutual_info_score,
    silhouette_score,
)


def compute_internal_clustering_metrics(
    x_embedded: np.ndarray,
    cluster_labels: np.ndarray,
    *,
    exclude_noise: bool = True,
    silhouette_sample_size: int = 8_000,
    metric: str = "euclidean",
    random_state: int = 42,
) -> dict[str, Any]:
    """Safely calculate Silhouette, Davies-Bouldin, and Calinski-Harabasz scores."""
    labels = np.asarray(cluster_labels, dtype=np.int32)
    n_total = len(labels)
    if n_total == 0:
        return {
            "metrics_valid": False,
            "status_note": "empty_input",
            "n_total": 0,
            "n_clustered_non_noise": 0,
            "n_clusters": 0,
            "n_noise": 0,
            "noise_pct": 0.0,
            "silhouette_score": None,
            "davies_bouldin_index": None,
            "calinski_harabasz_score": None,
        }

    noise_mask = labels == -1
    n_noise = int(noise_mask.sum())
    noise_pct = round((n_noise / n_total) * 100.0, 4)

    eval_mask = ~noise_mask if exclude_noise else np.ones(n_total, dtype=bool)
    x_eval = x_embedded[eval_mask]
    lbl_eval = labels[eval_mask]
    unique_clusters = np.unique(lbl_eval)
    n_clusters = int(len(unique_clusters))
    n_eval = int(len(lbl_eval))

    if n_clusters < 2:
        note = "degenerate_all_noise" if n_eval == 0 else "degenerate_single_cluster"
        return {
            "metrics_valid": False,
            "status_note": note,
            "n_total": int(n_total),
            "n_clustered_non_noise": n_eval,
            "n_clusters": n_clusters,
            "n_noise": n_noise,
            "noise_pct": noise_pct,
            "silhouette_score": None,
            "davies_bouldin_index": None,
            "calinski_harabasz_score": None,
        }

    if n_eval <= n_clusters:
        return {
            "metrics_valid": False,
            "status_note": "insufficient_points_relative_to_clusters",
            "n_total": int(n_total),
            "n_clustered_non_noise": n_eval,
            "n_clusters": n_clusters,
            "n_noise": n_noise,
            "noise_pct": noise_pct,
            "silhouette_score": None,
            "davies_bouldin_index": None,
            "calinski_harabasz_score": None,
        }

    sil_n = min(int(silhouette_sample_size), n_eval)
    sil = float(
        silhouette_score(
            x_eval,
            lbl_eval,
            metric=metric,
            sample_size=sil_n if sil_n < n_eval else None,
            random_state=random_state,
        )
    )
    dbi = float(davies_bouldin_score(x_eval, lbl_eval))
    ch = float(calinski_harabasz_score(x_eval, lbl_eval))

    return {
        "metrics_valid": True,
        "status_note": "valid_non_noise_clusters" if exclude_noise and n_noise > 0 else "valid",
        "n_total": int(n_total),
        "n_clustered_non_noise": n_eval,
        "n_clusters": n_clusters,
        "n_noise": n_noise,
        "noise_pct": noise_pct,
        "silhouette_sample_size": int(sil_n),
        "silhouette_metric": metric,
        "silhouette_score": round(sil, 6),
        "davies_bouldin_index": round(dbi, 6),
        "calinski_harabasz_score": round(ch, 4),
    }


def compute_posthoc_label_diagnostics(
    true_labels: np.ndarray,
    cluster_labels: np.ndarray,
) -> dict[str, Any]:
    """Compute strictly post-hoc Adjusted Rand Index (ARI) and Normalized Mutual Information (NMI).

    Evaluated ONLY after unsupervised clustering has completed; NEVER used to
    fit models or optimize cluster counts as supervised classification.
    """
    yt = np.asarray(true_labels, dtype=np.int32)
    cl = np.asarray(cluster_labels, dtype=np.int32)
    if len(yt) == 0:
        return {"ari_all": None, "nmi_all": None, "ari_non_noise": None, "nmi_non_noise": None}

    ari_all = float(adjusted_rand_score(yt, cl))
    nmi_all = float(normalized_mutual_info_score(yt, cl, average_method="arithmetic"))

    non_noise = cl != -1
    if int(non_noise.sum()) >= 2 and len(np.unique(cl[non_noise])) >= 2:
        ari_nn = float(adjusted_rand_score(yt[non_noise], cl[non_noise]))
        nmi_nn = float(normalized_mutual_info_score(yt[non_noise], cl[non_noise], average_method="arithmetic"))
    else:
        ari_nn = None
        nmi_nn = None

    return {
        "diagnostic_only_warning": "Post-hoc comparison against ground-truth labels only; labels were NOT used during clustering.",
        "ari_all": round(ari_all, 6),
        "nmi_all": round(nmi_all, 6),
        "ari_non_noise": round(ari_nn, 6) if ari_nn is not None else None,
        "nmi_non_noise": round(nmi_nn, 6) if nmi_nn is not None else None,
    }
