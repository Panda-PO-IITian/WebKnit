"""Neutral post-clustering profiling and publication-grade visualization for K-Means & DBSCAN."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import matplotlib

if "ipykernel" not in sys.modules:
    matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

PROFILE_KEY_FEATURES: tuple[str, ...] = (
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "subdomain_count",
    "subdomain_to_host_ratio",
    "hostname_digit_count",
    "url_digit_ratio",
    "hostname_hyphen_count",
    "url_entropy",
    "suspicious_keyword_count",
    "is_ip_host",
    "has_hex_or_long_encoded_run",
)


def profile_clusters(
    cluster_labels: np.ndarray,
    registrable_domains: pd.Series | np.ndarray,
    true_labels: np.ndarray,
    features_df: pd.DataFrame,
) -> list[dict[str, Any]]:
    """Compute neutral cluster profiles (Cluster 0, Cluster 1, ..., Noise (-1)).

    Never assigns deceptive names like 'Phishing Cluster'; always reports
    neutral IDs alongside actual legitimate/phishing composition and structural
    URL feature means.
    """
    cl = np.asarray(cluster_labels, dtype=np.int32)
    doms = np.asarray(registrable_domains, dtype=object)
    yt = np.asarray(true_labels, dtype=np.int32)
    n_total = len(cl)

    unique_ids = sorted(set(int(c) for c in cl), key=lambda c: (c == -1, c))
    rows: list[dict[str, Any]] = []

    for cid in unique_ids:
        mask = cl == cid
        cnt = int(mask.sum())
        if cnt == 0:
            continue
        n_doms = int(pd.Series(doms[mask]).nunique())
        n_legit = int((yt[mask] == 0).sum())
        n_phish = int((yt[mask] == 1).sum())
        sub_f = features_df.iloc[np.flatnonzero(mask)]

        label_name = "Noise (-1)" if cid == -1 else f"Cluster {cid}"
        entry: dict[str, Any] = {
            "cluster_id": int(cid),
            "cluster_label": label_name,
            "record_count": cnt,
            "share_pct": round((cnt / max(n_total, 1)) * 100.0, 3),
            "unique_registrable_domains": n_doms,
            "legitimate_count": n_legit,
            "phishing_count": n_phish,
            "legitimate_pct": round((n_legit / cnt) * 100.0, 2),
            "phishing_pct": round((n_phish / cnt) * 100.0, 2),
        }
        for col in PROFILE_KEY_FEATURES:
            if col in sub_f.columns:
                entry[f"mean_{col}"] = round(float(sub_f[col].mean()), 4)
        rows.append(entry)

    return rows


def render_kmeans_charts(
    k_sweep_exact: list[dict[str, Any]],
    k_sweep_minibatch: list[dict[str, Any]],
    selected_k: int,
    z_vis_2d: np.ndarray,
    cluster_vis_labels: np.ndarray,
    cluster_profiles: list[dict[str, Any]],
    charts_dir: Path,
) -> list[str]:
    """Render all three publication-quality K-Means research figures."""
    charts_dir.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update(
        {
            "figure.dpi": 150,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.grid": True,
            "grid.alpha": 0.25,
            "font.size": 9,
        }
    )
    generated: list[str] = []

    df_ex = pd.DataFrame(k_sweep_exact)
    df_mb = pd.DataFrame(k_sweep_minibatch)

    # Chart 5: Elbow (Inertia) + Silhouette + Davies-Bouldin & Calinski-Harabasz
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(15.0, 4.5))
    ax1.plot(df_ex["k"], df_ex["inertia"] / 1e5, marker="o", lw=2.0, color="#1565C0", label="Exact KMeans (30k unique domains)")
    ax1.axvline(selected_k, color="#C62828", ls="--", lw=1.4, label=f"Selected K={selected_k}")
    ax1.set_title("K-Means Elbow Curve (Inertia)")
    ax1.set_xlabel("Number of Clusters (K)")
    ax1.set_ylabel("Inertia (×10⁵)")
    ax1.set_xticks(df_ex["k"])
    ax1.legend(fontsize=8)

    ax2.plot(df_ex["k"], df_ex["silhouette_score"], marker="o", lw=2.0, color="#2E7D32", label="Exact KMeans (30k)")
    ax2.plot(df_mb["k"], df_mb["silhouette_score"], marker="s", lw=1.8, ls="--", color="#EF6C00", label="MiniBatchKMeans (463.9k)")
    ax2.axvline(selected_k, color="#C62828", ls="--", lw=1.4)
    ax2.set_title("Silhouette Score vs. K (Higher Is Better)")
    ax2.set_xlabel("Number of Clusters (K)")
    ax2.set_ylabel("Silhouette Score (n=8,000 sample)")
    ax2.set_xticks(df_ex["k"])
    ax2.legend(fontsize=8)

    ax3.plot(df_ex["k"], df_ex["davies_bouldin_index"], marker="o", lw=2.0, color="#6A1B9A", label="Davies-Bouldin (Lower Better)")
    ax3.axvline(selected_k, color="#C62828", ls="--", lw=1.4)
    ax3_r = ax3.twinx()
    ax3_r.spines["top"].set_visible(False)
    ax3_r.plot(df_ex["k"], df_ex["calinski_harabasz_score"], marker="^", lw=1.6, ls=":", color="#00897B", label="Calinski-Harabasz (Higher Better)")
    ax3.set_title("Davies-Bouldin & Calinski-Harabasz (Exact 30k)")
    ax3.set_xlabel("Number of Clusters (K)")
    ax3.set_ylabel("Davies-Bouldin Index", color="#6A1B9A")
    ax3_r.set_ylabel("Calinski-Harabasz Score", color="#00897B")
    ax3.set_xticks(df_ex["k"])
    lines1, labels1 = ax3.get_legend_handles_labels()
    lines2, labels2 = ax3_r.get_legend_handles_labels()
    ax3.legend(lines1 + lines2, labels1 + labels2, fontsize=7.5, loc="upper right")

    fig.tight_layout()
    p5 = charts_dir / "05_kmeans_elbow_and_silhouette.png"
    fig.savefig(p5)
    plt.close(fig)
    generated.append(p5.as_posix())

    # Chart 6: PCA-based Cluster Scatter Plot + Cluster Size Chart
    prof_df = pd.DataFrame(cluster_profiles)
    cmap = plt.get_cmap("tab10")
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 4.8))
    p1_lo, p1_hi = np.quantile(z_vis_2d[:, 0], [0.003, 0.997])
    p2_lo, p2_hi = np.quantile(z_vis_2d[:, 1], [0.003, 0.997])
    for cid in sorted(prof_df["cluster_id"].tolist()):
        m = cluster_vis_labels == cid
        ax1.scatter(
            z_vis_2d[m, 0],
            z_vis_2d[m, 1],
            s=8,
            alpha=0.35,
            color=cmap(cid % 10),
            label=f"Cluster {cid} (n={int(m.sum()):,})",
            rasterized=True,
        )
    ax1.set_xlim(p1_lo, p1_hi)
    ax1.set_ylim(p2_lo, p2_hi)
    ax1.set_xlabel("PC1")
    ax1.set_ylabel("PC2")
    ax1.set_title(f"K-Means (K={selected_k}) Clusters Projected to PC1 vs PC2 (Val Sample n={len(cluster_vis_labels):,})")
    ax1.legend(markerscale=2.0, fontsize=7.8, ncol=2)

    x = np.arange(len(prof_df))
    bar_colors = [cmap(int(cid) % 10) for cid in prof_df["cluster_id"]]
    ax2.bar(x, prof_df["record_count"], color=bar_colors, alpha=0.88)
    ax2.set_xticks(x)
    ax2.set_xticklabels(prof_df["cluster_label"], fontsize=8.5)
    ax2.set_ylabel("Validation URL Count")
    ax2.set_title(f"K-Means Cluster Sizes (Projected Validation Set, n={int(prof_df['record_count'].sum()):,})")
    for i, row in enumerate(prof_df.itertuples()):
        ax2.text(i, row.record_count + prof_df["record_count"].max() * 0.015, f"{row.share_pct:.1f}%", ha="center", fontsize=8)
    fig.tight_layout()
    p6 = charts_dir / "06_kmeans_clusters_pca_and_sizes.png"
    fig.savefig(p6)
    plt.close(fig)
    generated.append(p6.as_posix())

    # Chart 7: Post-Hoc Label Composition + Standardized Feature Profile Heatmap
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.0, 5.2), gridspec_kw={"width_ratios": [1.0, 1.35]})
    x = np.arange(len(prof_df))
    ax1.bar(x, prof_df["legitimate_pct"], label="Legitimate (0) %", color="#1565C0", alpha=0.88)
    ax1.bar(x, prof_df["phishing_pct"], bottom=prof_df["legitimate_pct"], label="Phishing (1) %", color="#C62828", alpha=0.88)
    ax1.axhline(34.15, color="white", ls="--", lw=1.2)
    ax1.set_xticks(x)
    ax1.set_xticklabels(prof_df["cluster_label"], fontsize=8.5)
    ax1.set_ylim(0, 108)
    ax1.set_ylabel("Post-Hoc Class Share (%)")
    ax1.set_title("Post-Hoc Label Composition per Neutral Cluster (Val)")
    ax1.legend(loc="upper right", fontsize=8)
    for i, row in enumerate(prof_df.itertuples()):
        ax1.text(i, 50, f"{row.phishing_pct:.1f}%\nphish", ha="center", va="center", fontsize=7.8, color="white", fontweight="bold")

    heat_cols = [
        "mean_url_length",
        "mean_hostname_length",
        "mean_path_length",
        "mean_query_length",
        "mean_subdomain_count",
        "mean_subdomain_to_host_ratio",
        "mean_hostname_digit_count",
        "mean_url_digit_ratio",
        "mean_hostname_hyphen_count",
        "mean_url_entropy",
        "mean_suspicious_keyword_count",
        "mean_is_ip_host",
    ]
    mat = prof_df[heat_cols].to_numpy(dtype=np.float64)
    # Z-score across clusters per feature so patterns are visually comparable
    col_std = np.where(np.std(mat, axis=0) > 1e-9, np.std(mat, axis=0), 1.0)
    zmat = (mat - np.mean(mat, axis=0)) / col_std
    im = ax2.imshow(zmat.T, cmap="RdBu_r", vmin=-2.0, vmax=2.0, aspect="auto")
    ax2.set_xticks(range(len(prof_df)))
    ax2.set_xticklabels(prof_df["cluster_label"], fontsize=8.5)
    ax2.set_yticks(range(len(heat_cols)))
    ax2.set_yticklabels([c.replace("mean_", "") for c in heat_cols], fontsize=8)
    for r in range(len(heat_cols)):
        for c in range(len(prof_df)):
            val = mat[c, r]
            txt = f"{val:.2f}" if val < 10 else f"{val:.0f}"
            ax2.text(c, r, txt, ha="center", va="center", fontsize=7.0, color="white" if abs(zmat[c, r]) > 1.25 else "black")
    fig.colorbar(im, ax=ax2, fraction=0.04, pad=0.03, label="Relative Z-Score Across Clusters")
    ax2.set_title("Cluster Structural Feature Profiles (Cell Text = Actual Mean)")
    fig.tight_layout()
    p7 = charts_dir / "07_kmeans_cluster_composition_and_profiles.png"
    fig.savefig(p7)
    plt.close(fig)
    generated.append(p7.as_posix())

    return generated


def render_dbscan_charts(
    kdist_curves: dict[str, list[float]],
    selected_eps: float,
    selected_space_label: str,
    z_sample_2d: np.ndarray,
    dbscan_labels: np.ndarray,
    dbscan_profiles: list[dict[str, Any]],
    charts_dir: Path,
) -> list[str]:
    """Render k-distance curves and DBSCAN cluster/noise analysis figures."""
    charts_dir.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update(
        {
            "figure.dpi": 150,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.grid": True,
            "grid.alpha": 0.25,
            "font.size": 9,
        }
    )
    generated: list[str] = []

    # Chart 8: k-Distance Curves for eps Selection
    fig, ax = plt.subplots(figsize=(10.5, 4.6))
    palette = ["#1565C0", "#2E7D32", "#EF6C00", "#6A1B9A"]
    for i, (label, vals) in enumerate(kdist_curves.items()):
        arr = np.asarray(vals, dtype=np.float64)
        pct_x = np.linspace(0, 100, len(arr))
        ax.plot(pct_x, arr, lw=1.9, color=palette[i % len(palette)], label=label)
    ax.axhline(selected_eps, color="#C62828", ls="--", lw=1.5, label=f"Selected eps = {selected_eps:.2f} ({selected_space_label})")
    ax.set_xlabel("Sample Percentile Sorted by k-Nearest-Neighbor Distance (%)")
    ax.set_ylabel("k-th Nearest Neighbor Distance")
    ax.set_title("DBSCAN k-Distance Curves Across Feature Spaces & min_samples (Domain-Aware Train Sample)")
    ax.set_ylim(0, min(float(np.quantile(next(iter(kdist_curves.values())), 0.995)) * 1.4, 20.0))
    ax.legend(fontsize=8)
    fig.tight_layout()
    p8 = charts_dir / "08_dbscan_kdistance_curves.png"
    fig.savefig(p8)
    plt.close(fig)
    generated.append(p8.as_posix())

    # Chart 9: DBSCAN Scatter (Clusters vs Noise) + Post-Hoc Composition of Top Clusters & Noise
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.8, 4.9))
    p1_lo, p1_hi = np.quantile(z_sample_2d[:, 0], [0.005, 0.995])
    p2_lo, p2_hi = np.quantile(z_sample_2d[:, 1], [0.005, 0.995])

    noise_mask = dbscan_labels == -1
    ax1.scatter(
        z_sample_2d[noise_mask, 0],
        z_sample_2d[noise_mask, 1],
        s=10,
        alpha=0.45,
        marker="x",
        color="#424242",
        label=f"Noise (-1) n={int(noise_mask.sum()):,}",
        rasterized=True,
    )
    cmap = plt.get_cmap("tab10")
    non_noise_ids = sorted(cid for cid in set(int(c) for c in dbscan_labels) if cid != -1)
    # Show top 8 largest clusters individually, group any tiny tail clusters
    size_order = sorted(non_noise_ids, key=lambda c: -int((dbscan_labels == c).sum()))
    for idx, cid in enumerate(size_order[:8]):
        m = dbscan_labels == cid
        ax1.scatter(
            z_sample_2d[m, 0],
            z_sample_2d[m, 1],
            s=8,
            alpha=0.40,
            color=cmap(idx % 10),
            label=f"Cluster {cid} (n={int(m.sum()):,})",
            rasterized=True,
        )
    if len(size_order) > 8:
        tail_mask = np.isin(dbscan_labels, size_order[8:])
        ax1.scatter(
            z_sample_2d[tail_mask, 0],
            z_sample_2d[tail_mask, 1],
            s=8,
            alpha=0.40,
            color="#BDBDBD",
            label=f"Other {len(size_order)-8} small clusters (n={int(tail_mask.sum()):,})",
            rasterized=True,
        )
    ax1.set_xlim(p1_lo, p1_hi)
    ax1.set_ylim(p2_lo, p2_hi)
    ax1.set_xlabel("PC1")
    ax1.set_ylabel("PC2")
    ax1.set_title(f"DBSCAN Density Clusters & Noise in PC1–PC2 Space (n={len(dbscan_labels):,})")
    ax1.legend(markerscale=1.8, fontsize=7.2, ncol=2)

    # Right panel: Post-hoc composition of top clusters + Noise (-1)
    prof_df = pd.DataFrame(dbscan_profiles)
    noise_rows = prof_df[prof_df["cluster_id"] == -1]
    cluster_rows = prof_df[prof_df["cluster_id"] != -1].sort_values("record_count", ascending=False).head(8)
    plot_df = pd.concat([cluster_rows, noise_rows], ignore_index=True)

    y = np.arange(len(plot_df))
    ax2.barh(y, plot_df["legitimate_pct"], label="Legitimate (0) %", color="#1565C0", alpha=0.88)
    ax2.barh(y, plot_df["phishing_pct"], left=plot_df["legitimate_pct"], label="Phishing (1) %", color="#C62828", alpha=0.88)
    ax2.set_yticks(y)
    ax2.set_yticklabels([f"{r.cluster_label} (n={r.record_count:,})" for r in plot_df.itertuples()], fontsize=8)
    ax2.invert_yaxis()
    ax2.set_xlim(0, 102)
    ax2.set_xlabel("Post-Hoc Class Composition (%)")
    ax2.set_title("DBSCAN Top Clusters & Noise (-1) Post-Hoc Label Mix")
    ax2.legend(loc="lower right", fontsize=8)
    for i, r in enumerate(plot_df.itertuples()):
        ax2.text(50, i, f"{r.phishing_pct:.1f}% phish", ha="center", va="center", fontsize=7.5, color="white", fontweight="bold")

    fig.tight_layout()
    p9 = charts_dir / "09_dbscan_clusters_and_noise_analysis.png"
    fig.savefig(p9)
    plt.close(fig)
    generated.append(p9.as_posix())

    return generated
