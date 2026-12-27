"""Regression coefficient inspection and diagnostic visualization utilities."""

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


def extract_linear_coefficients(reg_results: dict[str, Any], top_n: int = 15) -> pd.DataFrame:
    """Return top-N standardized regression coefficients comparing OLS, Ridge, and Lasso."""
    return pd.DataFrame(reg_results["coefficients"]).head(top_n)


def render_regression_charts(
    reg_results: dict[str, Any],
    charts_dir: Path,
) -> list[str]:
    """Render publication-quality regression comparison, residual, and coefficient charts."""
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

    models_dict = reg_results["models"]
    order = [
        "dummy_mean",
        "dummy_median",
        "simple_linear_regression",
        "multiple_linear_regression",
        "ridge_regression",
        "lasso_regression",
    ]
    labels = ["Dummy\n(Mean)", "Dummy\n(Median)", "Simple\nLinear", "Multiple\nOLS", "Ridge\n(L2)", "Lasso\n(L1)"]

    val_rmse = [models_dict[m]["val_metrics"]["rmse"] for m in order]
    test_rmse = [models_dict[m]["test_metrics"]["rmse"] for m in order]
    val_r2 = [models_dict[m]["val_metrics"]["r2"] for m in order]
    test_r2 = [models_dict[m]["test_metrics"]["r2"] for m in order]

    # Chart 10: Regression Model Comparison (RMSE and R^2 on Val & Test)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 4.6))
    x = np.arange(len(order))
    w = 0.36
    ax1.bar(x - w / 2, val_rmse, w, label="Validation RMSE", color="#1565C0", alpha=0.88)
    ax1.bar(x + w / 2, test_rmse, w, label="Held-Out Test RMSE", color="#2E7D32", alpha=0.88)
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=8.5)
    ax1.set_ylabel("RMSE (log10 milliseconds — Lower Is Better)")
    ax1.set_title("Regression Model Comparison: RMSE (UCI RT-IoT2022)")
    ax1.legend(fontsize=8)
    for i, (vr, tr) in enumerate(zip(val_rmse, test_rmse, strict=False)):
        ax1.text(i - w / 2, vr + 0.025, f"{vr:.3f}", ha="center", fontsize=7.3)
        ax1.text(i + w / 2, tr + 0.025, f"{tr:.3f}", ha="center", fontsize=7.3)

    ax2.bar(x - w / 2, val_r2, w, label="Validation R²", color="#1565C0", alpha=0.88)
    ax2.bar(x + w / 2, test_r2, w, label="Held-Out Test R²", color="#2E7D32", alpha=0.88)
    ax2.axhline(0.0, color="black", lw=0.8)
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=8.5)
    ax2.set_ylim(-0.08, 1.05)
    ax2.set_ylabel("R² (Explained Variance — Higher Is Better)")
    ax2.set_title("Regression Model Comparison: R² (Group-Split by id.orig_p)")
    ax2.legend(loc="lower right", fontsize=8)
    for i, (vr, tr) in enumerate(zip(val_r2, test_r2, strict=False)):
        ax2.text(i - w / 2, max(vr, 0) + 0.02, f"{vr:.3f}", ha="center", fontsize=7.3)
        ax2.text(i + w / 2, max(tr, 0) + 0.02, f"{tr:.3f}", ha="center", fontsize=7.3)

    fig.tight_layout()
    p10 = charts_dir / "10_regression_model_comparison.png"
    fig.savefig(p10)
    plt.close(fig)
    generated.append(p10.as_posix())

    # Chart 11: Actual vs Predicted + Residual vs Predicted + Residual Distribution
    payload = reg_results["_plot_payload"]
    y_test = payload["y_test"]
    y_pred = payload["best_test_pred"]
    best_name = payload["best_model_name"]
    resid = y_test - y_pred

    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(15.2, 4.6))
    ax1.scatter(y_test, y_pred, s=9, alpha=0.30, color="#1565C0", rasterized=True)
    lo, hi = float(min(y_test.min(), y_pred.min())), float(max(y_test.max(), y_pred.max()))
    ax1.plot([lo, hi], [lo, hi], "--", color="#C62828", lw=1.6, label="Perfect Prediction (y = ŷ)")
    ax1.set_xlabel("Actual log10(Flow Duration ms)")
    ax1.set_ylabel("Predicted log10(Flow Duration ms)")
    ax1.set_title(f"Actual vs. Predicted ({best_name}, Test n={len(y_test):,})")
    ax1.legend(fontsize=8)

    ax2.scatter(y_pred, resid, s=9, alpha=0.30, color="#2E7D32", rasterized=True)
    ax2.axhline(0.0, color="#C62828", ls="--", lw=1.5)
    ax2.set_xlabel("Predicted log10(Flow Duration ms)")
    ax2.set_ylabel("Residual (Actual − Predicted)")
    ax2.set_title("Residuals vs. Predicted Values")

    ax3.hist(resid, bins=45, color="#6A1B9A", alpha=0.82, edgecolor="white", linewidth=0.4)
    ax3.axvline(0.0, color="#C62828", ls="--", lw=1.5)
    ax3.axvline(float(np.mean(resid)), color="#EF6C00", ls=":", lw=1.5, label=f"Mean={np.mean(resid):+.3f}")
    ax3.set_xlabel("Residual (log10 ms)")
    ax3.set_ylabel("Flow Count")
    ax3.set_title("Test Residual Distribution")
    ax3.legend(fontsize=8)

    fig.tight_layout()
    p11 = charts_dir / "11_regression_actual_vs_predicted_and_residuals.png"
    fig.savefig(p11)
    plt.close(fig)
    generated.append(p11.as_posix())

    # Chart 12: Standardized Coefficients (Ridge vs Lasso) + Post-Hoc Residual by Attack Type
    coef_df = extract_linear_coefficients(reg_results, top_n=14)
    atk_df = pd.DataFrame(reg_results["test_attack_type_residuals"])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.0, 5.2))
    y_c = np.arange(len(coef_df))
    ax1.barh(y_c - 0.18, coef_df["ridge_coef"], 0.35, label="Ridge (L2)", color="#1565C0", alpha=0.88)
    ax1.barh(y_c + 0.18, coef_df["lasso_coef"], 0.35, label="Lasso (L1)", color="#EF6C00", alpha=0.88)
    ax1.axvline(0.0, color="black", lw=0.8)
    ax1.set_yticks(y_c)
    ax1.set_yticklabels(coef_df["feature"], fontsize=8)
    ax1.invert_yaxis()
    ax1.set_xlabel("Standardized Regression Coefficient (log10 ms per SD)")
    ax1.set_title("Top 14 Non-Temporal Structural Predictors (Ridge vs. Lasso)")
    ax1.legend(fontsize=8)

    y_a = np.arange(len(atk_df))
    bar_cols = ["#C62828" if r > 0.2 else "#1565C0" for r in atk_df["mean_residual"]]
    ax2.barh(y_a, atk_df["mean_residual"], color=bar_cols, alpha=0.86)
    ax2.axvline(0.0, color="black", lw=0.9)
    ax2.set_yticks(y_a)
    ax2.set_yticklabels([f"{r.attack_type} (n={r.test_count:,})" for r in atk_df.itertuples()], fontsize=8)
    ax2.invert_yaxis()
    min_r = float(atk_df["mean_residual"].min())
    max_r = float(atk_df["mean_residual"].max())
    ax2.set_xlim(min(min_r - 0.13, -0.45), max(max_r + 0.10, 0.22))
    ax2.set_xlabel("Mean Residual (Actual − Predicted log10 ms)")
    ax2.set_title("Post-Hoc Test Residual Bias by Traffic / Attack Type")
    for i, r in enumerate(atk_df.itertuples()):
        offset = 0.018 if r.mean_residual >= 0 else -0.018
        ha = "left" if r.mean_residual >= 0 else "right"
        ax2.text(r.mean_residual + offset, i, f"{r.mean_residual:+.2f}", va="center", ha=ha, fontsize=8)

    fig.tight_layout()
    p12 = charts_dir / "12_regression_coefficients_and_attack_residuals.png"
    fig.savefig(p12)
    plt.close(fig)
    generated.append(p12.as_posix())

    return generated
