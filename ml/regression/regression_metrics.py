"""Continuous regression metrics and residual diagnostics."""

from __future__ import annotations

from typing import Any

import numpy as np
from scipy.stats import kurtosis, skew
from sklearn.metrics import mean_absolute_error, mean_squared_error, median_absolute_error, r2_score


def compute_regression_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
) -> dict[str, Any]:
    """Compute MAE, MSE, RMSE, R-squared, and interpretable log10-order accuracy metrics."""
    yt = np.asarray(y_true, dtype=np.float64)
    yp = np.asarray(y_pred, dtype=np.float64)
    if not np.all(np.isfinite(yp)):
        raise ValueError("Regression predictions contain non-finite (NaN/Inf) values.")

    mae = float(mean_absolute_error(yt, yp))
    mse = float(mean_squared_error(yt, yp))
    rmse = float(np.sqrt(mse))
    r2 = float(r2_score(yt, yp))
    medae = float(median_absolute_error(yt, yp))
    abs_err = np.abs(yt - yp)

    return {
        "n_samples": int(len(yt)),
        "mae": round(mae, 6),
        "mse": round(mse, 6),
        "rmse": round(rmse, 6),
        "r2": round(r2, 6),
        "median_abs_error": round(medae, 6),
        "pct_within_0_5_log10": round(float(np.mean(abs_err <= 0.5)) * 100.0, 2),
        "pct_within_1_0_log10": round(float(np.mean(abs_err <= 1.0)) * 100.0, 2),
    }


def compute_residual_diagnostics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
) -> dict[str, Any]:
    """Summarize residual distribution, bias, spread, and heteroscedasticity correlation."""
    yt = np.asarray(y_true, dtype=np.float64)
    yp = np.asarray(y_pred, dtype=np.float64)
    resid = yt - yp  # positive residual => actual duration LONGER than predicted

    abs_resid = np.abs(resid)
    hetero_corr = (
        float(np.corrcoef(yp, abs_resid)[0, 1]) if np.std(yp) > 1e-12 and np.std(abs_resid) > 1e-12 else 0.0
    )

    return {
        "residual_count": int(len(resid)),
        "mean_residual": round(float(np.mean(resid)), 6),
        "std_residual": round(float(np.std(resid)), 6),
        "median_residual": round(float(np.median(resid)), 6),
        "p5_residual": round(float(np.quantile(resid, 0.05)), 6),
        "p95_residual": round(float(np.quantile(resid, 0.95)), 6),
        "min_residual": round(float(np.min(resid)), 6),
        "max_residual": round(float(np.max(resid)), 6),
        "skewness": round(float(skew(resid)), 4),
        "excess_kurtosis": round(float(kurtosis(resid)), 4),
        "pred_vs_abs_residual_corr": round(hetero_corr, 4),
    }
