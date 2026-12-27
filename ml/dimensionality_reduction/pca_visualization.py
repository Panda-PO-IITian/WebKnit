"""Publication-quality matplotlib visualizations for WebKnit Block 4 PCA research."""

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

from ml.features.feature_schema import FEATURE_NAMES

MODE_LABELS = {
    "standard_scaled": "Exp A: StandardScaler",
    "robust_scaled": "Exp B: RobustScaler",
    "distribution_aware": "Exp C: Log1p + StandardScaler",
}
MODE_COLORS = {
    "standard_scaled": "#1565C0",
    "robust_scaled": "#EF6C00",
    "distribution_aware": "#2E7D32",
}


def render_pca_charts(
    pca_experiments: dict[str, dict[str, Any]],
    primary_mode: str,
    z_val_vis: np.ndarray,
    y_val_vis: np.ndarray,
    vis_domain_count: int,
    loading_rows: list[dict[str, Any]],
    cls_comparison_rows: list[dict[str, Any]],
    charts_dir: Path,
) -> list[str]:
    """Generate all four Block 4 PCA visualization figures under ``charts_dir``."""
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

    # 1. Scree Plot + Cumulative Explained Variance across Experiments A, B, C
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 4.8))
    pcs = np.arange(1, len(FEATURE_NAMES) + 1)
    for mode, exp in pca_experiments.items():
        evr = np.array(exp["explained_variance_ratio"]) * 100.0
        cum = np.array(exp["cumulative_explained_variance"]) * 100.0
        lbl = MODE_LABELS.get(mode, mode)
        col = MODE_COLORS.get(mode, "#424242")
        ax1.plot(pcs[:20], evr[:20], marker="o", ms=3.5, lw=1.8, color=col, label=lbl)
        k90 = exp["components_for_targets"]["var_90"]
        ax2.plot(pcs, cum, lw=2.0, color=col, label=f"{lbl} (90% @ {k90} PCs)")

    ax1.set_title("PCA Scree Plot (First 20 Components; Train n=463,898)")
    ax1.set_xlabel("Principal Component Index")
    ax1.set_ylabel("Individual Explained Variance (%)")
    ax1.set_xticks(range(1, 21, 2))
    ax1.legend(fontsize=8)

    for thresh, ls in [(80, ":"), (90, "--"), (95, "-.")]:
        ax2.axhline(thresh, color="#616161", linestyle=ls, lw=1.1, alpha=0.8)
        ax2.text(35.5, thresh + 0.8, f"{thresh}%", ha="right", fontsize=8, color="#424242")
    ax2.set_title("Cumulative Explained Variance Across Preprocessing Modes")
    ax2.set_xlabel("Number of Principal Components")
    ax2.set_ylabel("Cumulative Explained Variance (%)")
    ax2.set_ylim(0, 104)
    ax2.legend(loc="lower right", fontsize=8)
    fig.tight_layout()
    p1 = charts_dir / "01_pca_scree_and_cumulative_variance.png"
    fig.savefig(p1)
    plt.close(fig)
    generated.append(p1.as_posix())

    # 2. Domain-Aware Validation Scatter Plots: PC1 vs PC2 and PC1 vs PC3 (labels colored post-hoc)
    evr_prim = pca_experiments[primary_mode]["explained_variance_ratio"]
    leg_mask = y_val_vis == 0
    ph_mask = y_val_vis == 1
    n_vis = len(y_val_vis)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 5.0))

    # Clip 0.5%–99.5% display window so rare extreme outliers don't crush visual structure
    p1_lo, p1_hi = np.quantile(z_val_vis[:, 0], [0.003, 0.997])
    p2_lo, p2_hi = np.quantile(z_val_vis[:, 1], [0.003, 0.997])
    p3_lo, p3_hi = np.quantile(z_val_vis[:, 2], [0.003, 0.997])

    ax1.scatter(z_val_vis[leg_mask, 0], z_val_vis[leg_mask, 1], s=7, alpha=0.28, color="#1565C0", label=f"Legitimate (0) n={int(leg_mask.sum()):,}", rasterized=True)
    ax1.scatter(z_val_vis[ph_mask, 0], z_val_vis[ph_mask, 1], s=7, alpha=0.28, color="#C62828", label=f"Phishing (1) n={int(ph_mask.sum()):,}", rasterized=True)
    ax1.set_xlim(p1_lo, p1_hi)
    ax1.set_ylim(p2_lo, p2_hi)
    ax1.set_xlabel(f"PC1 ({evr_prim[0]*100:.2f}% var)")
    ax1.set_ylabel(f"PC2 ({evr_prim[1]*100:.2f}% var)")
    ax1.set_title("Validation Projection: PC1 vs PC2 (Labels Applied Post-Hoc)")
    ax1.legend(markerscale=2.2, fontsize=8)

    ax2.scatter(z_val_vis[leg_mask, 0], z_val_vis[leg_mask, 2], s=7, alpha=0.28, color="#1565C0", label=f"Legitimate (0) n={int(leg_mask.sum()):,}", rasterized=True)
    ax2.scatter(z_val_vis[ph_mask, 0], z_val_vis[ph_mask, 2], s=7, alpha=0.28, color="#C62828", label=f"Phishing (1) n={int(ph_mask.sum()):,}", rasterized=True)
    ax2.set_xlim(p1_lo, p1_hi)
    ax2.set_ylim(p3_lo, p3_hi)
    ax2.set_xlabel(f"PC1 ({evr_prim[0]*100:.2f}% var)")
    ax2.set_ylabel(f"PC3 ({evr_prim[2]*100:.2f}% var)")
    ax2.set_title("Validation Projection: PC1 vs PC3 (Labels Applied Post-Hoc)")
    ax2.legend(markerscale=2.2, fontsize=8)

    fig.suptitle(
        f"Exploratory PCA Projections ({MODE_LABELS[primary_mode]}) — Domain-Aware Val Sample "
        f"(n={n_vis:,} URLs across {vis_domain_count:,} Unique Domains; 0.3%–99.7% Window)",
        fontsize=10.5,
        y=1.01,
    )
    fig.tight_layout()
    p2 = charts_dir / "02_pca_2d_projections_pc1_pc2_pc3.png"
    fig.savefig(p2, bbox_inches="tight")
    plt.close(fig)
    generated.append(p2.as_posix())

    # 3. Component Loadings Heatmap (Top 18 features across PC1..PC5) + PC1–PC3 feature contributions
    ld_df = pd.DataFrame(loading_rows)
    piv = ld_df.pivot(index="original_feature", columns="principal_component", values="loading")[
        ["PC1", "PC2", "PC3", "PC4", "PC5"]
    ]
    top_feats = piv.abs().max(axis=1).sort_values(ascending=False).head(18).index.tolist()
    sub_piv = piv.loc[top_feats]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.8, 6.2), gridspec_kw={"width_ratios": [1.15, 1.0]})
    im = ax1.imshow(sub_piv.to_numpy(), cmap="RdBu_r", vmin=-0.55, vmax=0.55, aspect="auto")
    ax1.set_xticks(range(5))
    ax1.set_xticklabels([f"PC{i+1}\n({evr_prim[i]*100:.1f}%)" for i in range(5)], fontsize=8.5)
    ax1.set_yticks(range(len(top_feats)))
    ax1.set_yticklabels(top_feats, fontsize=8.2)
    for r in range(len(top_feats)):
        for c in range(5):
            val = sub_piv.iloc[r, c]
            txt_col = "white" if abs(val) > 0.33 else "black"
            ax1.text(c, r, f"{val:+.2f}", ha="center", va="center", fontsize=7.2, color=txt_col)
    fig.colorbar(im, ax=ax1, fraction=0.045, pad=0.03, label="Component Loading")
    ax1.set_title(f"Top 18 Feature Loadings Across PC1–PC5 ({MODE_LABELS[primary_mode]})")

    # Right panel: Total variance-weighted squared loading contribution across PC1–PC5
    evr_w = np.array(evr_prim[:5])
    contrib = ((piv.to_numpy() ** 2) * evr_w[None, :]).sum(axis=1)
    contrib_s = pd.Series(contrib, index=piv.index).sort_values(ascending=False).head(15)
    y_pos = np.arange(len(contrib_s))
    ax2.barh(y_pos, contrib_s.to_numpy() * 100.0, color="#2E7D32", alpha=0.88)
    ax2.set_yticks(y_pos)
    ax2.set_yticklabels(contrib_s.index, fontsize=8.2)
    ax2.invert_yaxis()
    ax2.set_xlabel("Variance-Weighted Contribution to PC1–PC5 (%)")
    ax2.set_title("Top 15 Original Features Driving PC1–PC5 Variance")
    fig.tight_layout()
    p3 = charts_dir / "03_pca_component_loadings_heatmap.png"
    fig.savefig(p3)
    plt.close(fig)
    generated.append(p3.as_posix())

    # 4. PCA Classification Comparison (Original 36 vs PCA 80/90/95%)
    cdf = pd.DataFrame(cls_comparison_rows)
    models = list(dict.fromkeys(cdf["model_name"].tolist()))
    cfgs = list(dict.fromkeys(cdf["feature_representation"].tolist()))
    cfg_colors = {"original_36": "#1565C0", "pca_var_80": "#EF6C00", "pca_var_90": "#2E7D32", "pca_var_95": "#6A1B9A"}
    cfg_labels = {}
    for cfg in cfgs:
        dims = int(cdf.loc[cdf["feature_representation"] == cfg, "n_components"].iloc[0])
        cfg_labels[cfg] = f"Original ({dims}D)" if cfg == "original_36" else f"PCA {cfg[-2:]}% ({dims}D)"

    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(15.0, 4.7))
    x = np.arange(len(models))
    w = 0.19
    offsets = np.linspace(-1.5 * w, 1.5 * w, len(cfgs))

    for off, cfg in zip(offsets, cfgs, strict=False):
        sub = cdf[cdf["feature_representation"] == cfg].set_index("model_name").reindex(models)
        ax1.bar(x + off, sub["val_pr_auc"], w, label=cfg_labels[cfg], color=cfg_colors.get(cfg, "#424242"))
        ax2.bar(x + off, sub["val_f1"], w, label=cfg_labels[cfg], color=cfg_colors.get(cfg, "#424242"))
        ax3.bar(x + off, sub["fit_time_seconds"], w, label=cfg_labels[cfg], color=cfg_colors.get(cfg, "#424242"))

    for ax, title, ylabel, ylim in [
        (ax1, "Validation PR-AUC", "PR-AUC (Average Precision)", (0.75, 1.01)),
        (ax2, "Validation F1 (FPR ≤ 5% Policy)", "F1-Score", (0.65, 0.98)),
        (ax3, "Training Fit Time", "Seconds (log-sensitive linear scale)", None),
    ]:
        ax.set_xticks(x)
        ax.set_xticklabels([m.replace("_", "\n") for m in models], fontsize=8.5)
        ax.set_title(title)
        ax.set_ylabel(ylabel)
        if ylim is not None:
            ax.set_ylim(*ylim)
    ax1.legend(loc="lower right", fontsize=7.8)
    fig.suptitle(
        f"Original 36 Features vs. PCA-Reduced Inputs ({MODE_LABELS[primary_mode]}) — Locked Validation Split (n=134,831)",
        fontsize=10.5,
        y=1.01,
    )
    fig.tight_layout()
    p4 = charts_dir / "04_pca_classification_comparison.png"
    fig.savefig(p4, bbox_inches="tight")
    plt.close(fig)
    generated.append(p4.as_posix())

    return generated
