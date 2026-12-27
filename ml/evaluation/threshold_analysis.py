"""Validation threshold sweep and operating-point selection policy.

Supports both probabilistic scores (``predict_proba``) and raw decision margins
(``LinearSVC.decision_function``) without misrepresenting margins as probabilities.
"""

from __future__ import annotations

from typing import Any

import numpy as np

from ml.evaluation.classification_metrics import compute_binary_classification_metrics


def build_candidate_thresholds(y_score: np.ndarray, score_type: str) -> list[float]:
    """Generate deterministic candidate thresholds appropriate for ``score_type``."""
    if score_type == "probability":
        grid = sorted(
            {
                round(float(t), 4)
                for t in list(np.linspace(0.05, 0.95, 19)) + list(np.linspace(0.20, 0.80, 31))
            }
        )
        return grid

    # Decision margins (e.g., LinearSVC): combine quantile grid with 0.0 natural hyperplane
    quantiles = np.quantile(y_score, np.linspace(0.05, 0.95, 29))
    grid = sorted({round(float(t), 5) for t in list(quantiles) + [0.0]})
    return grid


def sweep_thresholds(
    y_true: np.ndarray,
    y_score: np.ndarray,
    score_type: str = "probability",
    thresholds: list[float] | None = None,
) -> list[dict[str, Any]]:
    """Evaluate classification metrics across candidate thresholds on validation data."""
    yt = np.asarray(y_true, dtype=np.int32)
    ys = np.asarray(y_score, dtype=np.float64)
    cand = thresholds if thresholds is not None else build_candidate_thresholds(ys, score_type)

    rows: list[dict[str, Any]] = []
    for thr in cand:
        yp = (ys >= thr).astype(np.int32)
        m = compute_binary_classification_metrics(yt, yp, y_score=None, score_type=score_type)
        cm = m["confusion_matrix"]
        rows.append(
            {
                "threshold": float(thr),
                "precision": m["precision"],
                "recall": m["recall"],
                "f1_score": m["f1_score"],
                "specificity": m["specificity"],
                "false_positive_rate": m["false_positive_rate"],
                "accuracy": m["accuracy"],
                "tn": cm["tn"],
                "fp": cm["fp"],
                "fn": cm["fn"],
                "tp": cm["tp"],
                "false_alarms": cm["fp"],
                "missed_phishing": cm["fn"],
            }
        )
    return rows


def select_operating_threshold(
    sweep_rows: list[dict[str, Any]],
    score_type: str = "probability",
    max_fpr_provisional: float = 0.05,
    low_fpr_cap: float = 0.03,
    high_recall_fpr_cap: float = 0.15,
) -> dict[str, Any]:
    """Identify operating points (High-Recall, Balanced-F1, Low-FPR) and provisional threshold.

    Provisional selection policy (strictly on validation data):
        Choose the threshold maximizing validation F1-score among candidates
        whose validation False-Positive Rate satisfies ``FPR <= 0.05`` (at most
        5% false alarms on legitimate websites). If no threshold meets that cap
        with positive recall, fall back transparently to overall max-F1.
    """
    if not sweep_rows:
        raise ValueError("Cannot select threshold from empty sweep_rows.")

    default_thr = 0.5 if score_type == "probability" else 0.0
    default_row = min(sweep_rows, key=lambda r: abs(r["threshold"] - default_thr))

    # 1. Balanced F1 (unconstrained max F1)
    balanced_row = max(sweep_rows, key=lambda r: (r["f1_score"], -r["false_positive_rate"]))

    # 2. Low-FPR operating point (FPR <= 3% maximizing recall, then F1)
    low_fpr_candidates = [
        r
        for r in sweep_rows
        if r["false_positive_rate"] is not None
        and r["false_positive_rate"] <= low_fpr_cap
        and r["recall"] > 0
    ]
    low_fpr_row = (
        max(low_fpr_candidates, key=lambda r: (r["recall"], r["f1_score"]))
        if low_fpr_candidates
        else min(sweep_rows, key=lambda r: (r["false_positive_rate"] or 1.0, -r["recall"]))
    )

    # 3. High-Recall operating point (FPR <= 15% maximizing recall, then precision)
    high_rec_candidates = [
        r
        for r in sweep_rows
        if r["false_positive_rate"] is not None and r["false_positive_rate"] <= high_recall_fpr_cap
    ]
    high_recall_row = (
        max(high_rec_candidates, key=lambda r: (r["recall"], r["precision"]))
        if high_rec_candidates
        else max(sweep_rows, key=lambda r: (r["recall"], r["precision"]))
    )

    # 4. Provisional operating point: max F1 subject to FPR <= 5%
    provisional_candidates = [
        r
        for r in sweep_rows
        if r["false_positive_rate"] is not None
        and r["false_positive_rate"] <= max_fpr_provisional
        and r["recall"] > 0
    ]
    if provisional_candidates:
        provisional_row = max(
            provisional_candidates, key=lambda r: (r["f1_score"], r["recall"], -r["false_positive_rate"])
        )
        policy_note = (
            f"Selected max-F1 validation threshold satisfying FPR <= {max_fpr_provisional:.0%} "
            "to balance phishing detection against legitimate-site false alarms."
        )
    else:
        provisional_row = balanced_row
        policy_note = (
            f"No candidate achieved positive recall with FPR <= {max_fpr_provisional:.0%}; "
            "fell back to unconstrained validation max-F1."
        )

    return {
        "score_type": score_type,
        "selection_policy": policy_note,
        "selected_threshold": float(provisional_row["threshold"]),
        "provisional_operating_point": provisional_row,
        "default_threshold_point": default_row,
        "operating_points": {
            "high_recall": high_recall_row,
            "balanced_f1": balanced_row,
            "low_fpr": low_fpr_row,
        },
        "sweep_table": sweep_rows,
    }
