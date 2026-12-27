"""Model reliability and raw-score calibration diagnostics.

Preserves raw model outputs without automatically applying isotonic or Platt
calibration (Section 11). Evaluates uniform 10-bin ECE, quantile 10-bin ECE,
Brier score, Log loss, reliability tables, and per-source calibration drift.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import brier_score_loss, log_loss


def _compute_ece_table(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    edges: np.ndarray,
) -> tuple[float, list[dict[str, Any]]]:
    n = len(y_true)
    if n == 0:
        return 0.0, []

    ece = 0.0
    bins_out: list[dict[str, Any]] = []
    n_bins = len(edges) - 1
    for i in range(n_bins):
        lo = float(edges[i])
        hi = float(edges[i + 1])
        if i == n_bins - 1:
            mask = (y_prob >= lo) & (y_prob <= hi)
        else:
            mask = (y_prob >= lo) & (y_prob < hi)
        cnt = int(mask.sum())
        if cnt == 0:
            bins_out.append(
                {
                    "bin_index": i,
                    "bin_lower": round(lo, 4),
                    "bin_upper": round(hi, 4),
                    "count": 0,
                    "mean_predicted_score": None,
                    "empirical_phishing_rate": None,
                    "abs_calibration_gap": None,
                }
            )
            continue
        conf = float(np.mean(y_prob[mask]))
        acc = float(np.mean(y_true[mask]))
        gap = abs(acc - conf)
        ece += (cnt / n) * gap
        bins_out.append(
            {
                "bin_index": i,
                "bin_lower": round(lo, 4),
                "bin_upper": round(hi, 4),
                "count": cnt,
                "mean_predicted_score": round(conf, 6),
                "empirical_phishing_rate": round(acc, 6),
                "abs_calibration_gap": round(gap, 6),
            }
        )
    return round(float(ece), 6), bins_out


def evaluate_calibration(
    y_true: np.ndarray,
    y_score: np.ndarray,
    score_type: str = "probability",
    dataset_sources: pd.Series | None = None,
    n_bins: int = 10,
) -> dict[str, Any]:
    """Evaluate reliability diagrams, Brier score, Log loss, and ECE on raw model scores."""
    yt = np.asarray(y_true, dtype=np.int32)
    ys = np.asarray(y_score, dtype=np.float64)

    if score_type != "probability":
        return {
            "applicable": False,
            "score_type": score_type,
            "calibration_applied": False,
            "note": (
                "Raw LinearSVC outputs are signed hyperplane margins, not calibrated probabilities. "
                "Probability calibration metrics (Brier, Log loss, ECE) are intentionally omitted "
                "rather than treating raw margins as probabilities."
            ),
        }

    probs = np.clip(ys, 0.0, 1.0)
    probs_ll = np.clip(ys, 1e-7, 1.0 - 1e-7)
    both_classes = yt.min() < yt.max()

    brier = float(brier_score_loss(yt, probs, pos_label=1))
    logloss = float(log_loss(yt, probs_ll, labels=[0, 1])) if both_classes else None

    uniform_edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece_uniform, uniform_bins = _compute_ece_table(yt, probs, uniform_edges)

    # Quantile-based edges (deduplicated safely for concentrated distributions like Naive Bayes)
    q_edges = np.unique(np.quantile(probs, np.linspace(0.0, 1.0, n_bins + 1)))
    if len(q_edges) >= 2:
        q_edges[0] = 0.0
        q_edges[-1] = 1.0
        ece_quantile, _ = _compute_ece_table(yt, probs, q_edges)
    else:
        ece_quantile = ece_uniform

    per_source: dict[str, Any] = {}
    if dataset_sources is not None:
        src_arr = dataset_sources.astype(str).to_numpy()
        for src in sorted(set(src_arr)):
            m = src_arr == src
            if int(m.sum()) < 50:
                continue
            yt_s = yt[m]
            p_s = probs[m]
            p_ll_s = probs_ll[m]
            ece_s, _ = _compute_ece_table(yt_s, p_s, uniform_edges)
            per_source[src] = {
                "count": int(m.sum()),
                "empirical_phishing_rate": round(float(np.mean(yt_s)), 6),
                "mean_predicted_score": round(float(np.mean(p_s)), 6),
                "brier_score": round(float(brier_score_loss(yt_s, p_s, pos_label=1)), 6),
                "log_loss": round(float(log_loss(yt_s, p_ll_s, labels=[0, 1])), 6)
                if yt_s.min() < yt_s.max()
                else None,
                "ece_uniform_10bin": ece_s,
            }

    return {
        "applicable": True,
        "score_type": score_type,
        "calibration_applied": False,
        "binning_method": f"{n_bins}-bin uniform [0.0, 1.0] (plus quantile-bin sensitivity check)",
        "brier_score": round(brier, 6),
        "log_loss": round(logloss, 6) if logloss is not None else None,
        "ece_uniform_10bin": ece_uniform,
        "ece_quantile_10bin": ece_quantile,
        "mean_predicted_score": round(float(np.mean(probs)), 6),
        "empirical_phishing_rate": round(float(np.mean(yt)), 6),
        "reliability_bins": uniform_bins,
        "per_source_calibration": per_source,
        "interpretation_warning": (
            "Raw classifier scores reflect training benchmark prevalence (~34.6% phishing), "
            "NOT real-world browsing prevalence. Do not interpret raw scores as true real-world probabilities."
        ),
    }
