"""Binary classification metrics, latency measurement, and domain-grouped bootstrap CIs.

Label convention strictly enforced:
    * ``0`` = legitimate / benign (negative class)
    * ``1`` = phishing (positive class)
"""

from __future__ import annotations

import time
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_score,
    recall_score,
    roc_auc_score,
)


def get_positive_scores(estimator: Any, x_data: np.ndarray) -> tuple[np.ndarray, str]:
    """Return continuous positive-class (1 = phishing) scores and their semantic type.

    Returns ``(scores, score_type)`` where ``score_type`` is either ``"probability"``
    (from ``predict_proba``) or ``"decision_margin"`` (from ``decision_function``).
    Never converts raw SVM margins into fake probabilities.
    """
    if hasattr(estimator, "predict_proba"):
        probs = estimator.predict_proba(x_data)
        classes = getattr(estimator, "classes_", np.array([0, 1]))
        pos_idx = int(np.where(classes == 1)[0][0])
        return np.asarray(probs[:, pos_idx], dtype=np.float64), "probability"
    if hasattr(estimator, "decision_function"):
        margins = estimator.decision_function(x_data)
        return np.asarray(margins, dtype=np.float64), "decision_margin"
    preds = estimator.predict(x_data)
    return np.asarray(preds, dtype=np.float64), "hard_prediction"


def compute_binary_classification_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: np.ndarray | None = None,
    score_type: str = "probability",
) -> dict[str, Any]:
    """Compute all required binary classification metrics with phishing (1) as positive class."""
    yt = np.asarray(y_true, dtype=np.int32)
    yp = np.asarray(y_pred, dtype=np.int32)
    n = int(len(yt))
    if n == 0:
        return {"support_total": 0}

    cm = confusion_matrix(yt, yp, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    acc = float(accuracy_score(yt, yp))
    prec = float(precision_score(yt, yp, pos_label=1, zero_division=0))
    rec = float(recall_score(yt, yp, pos_label=1, zero_division=0))
    f1 = float(f1_score(yt, yp, pos_label=1, zero_division=0))
    spec = float(tn / (tn + fp)) if (tn + fp) > 0 else None
    fpr = float(fp / (tn + fp)) if (tn + fp) > 0 else None

    both_classes = (tn + fp) > 0 and (tp + fn) > 0
    roc_auc: float | None = None
    pr_auc: float | None = None
    brier: float | None = None
    logloss: float | None = None

    if y_score is not None and both_classes:
        ys = np.asarray(y_score, dtype=np.float64)
        roc_auc = float(roc_auc_score(yt, ys))
        pr_auc = float(average_precision_score(yt, ys, pos_label=1))
        if score_type == "probability":
            clipped = np.clip(ys, 1e-7, 1.0 - 1e-7)
            brier = float(brier_score_loss(yt, np.clip(ys, 0.0, 1.0), pos_label=1))
            logloss = float(log_loss(yt, clipped, labels=[0, 1]))

    return {
        "positive_class": 1,
        "support_total": n,
        "support_legitimate_0": tn + fp,
        "support_phishing_1": tp + fn,
        "predicted_phishing_1": tp + fp,
        "accuracy": round(acc, 6),
        "precision": round(prec, 6),
        "recall": round(rec, 6),
        "f1_score": round(f1, 6),
        "specificity": round(spec, 6) if spec is not None else None,
        "false_positive_rate": round(fpr, 6) if fpr is not None else None,
        "roc_auc": round(roc_auc, 6) if roc_auc is not None else None,
        "pr_auc": round(pr_auc, 6) if pr_auc is not None else None,
        "brier_score": round(brier, 6) if brier is not None else None,
        "log_loss": round(logloss, 6) if logloss is not None else None,
        "score_type": score_type,
        "confusion_matrix": {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
            "tn_pct": round((tn / n) * 100.0, 4),
            "fp_pct": round((fp / n) * 100.0, 4),
            "fn_pct": round((fn / n) * 100.0, 4),
            "tp_pct": round((tp / n) * 100.0, 4),
        },
        "false_alarms_fp": fp,
        "missed_phishing_fn": fn,
    }


def measure_prediction_latency(
    estimator: Any,
    x_eval: np.ndarray,
    single_repeats: int = 50,
    batch_sample_size: int = 10_000,
) -> dict[str, float]:
    """Measure both single-URL latency (ms) and batch throughput latency (ms per 1,000 URLs)."""
    n_batch = min(batch_sample_size, len(x_eval))
    x_batch = x_eval[:n_batch]
    x_one = x_eval[:1]

    # Warmup single call
    _ = get_positive_scores(estimator, x_one)

    t0 = time.perf_counter()
    for _ in range(single_repeats):
        _ = get_positive_scores(estimator, x_one)
    single_ms = ((time.perf_counter() - t0) / single_repeats) * 1000.0

    t1 = time.perf_counter()
    _ = get_positive_scores(estimator, x_batch)
    batch_sec = time.perf_counter() - t1
    ms_per_1k = (batch_sec / max(n_batch, 1)) * 1000.0 * 1000.0

    return {
        "single_url_latency_ms": round(single_ms, 4),
        "batch_sample_size": int(n_batch),
        "batch_total_seconds": round(batch_sec, 4),
        "batch_latency_ms_per_1000_urls": round(ms_per_1k, 4),
    }


def domain_grouped_bootstrap_ci(
    y_true: np.ndarray,
    y_score: np.ndarray,
    threshold: float,
    domains: pd.Series | np.ndarray,
    n_bootstrap: int = 200,
    seed: int = 42,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Compute 95% confidence intervals via registrable-domain-grouped bootstrap resampling.

    Resamples complete ``registrable_domain`` clusters with replacement so
    confidence intervals account for within-domain correlation. Uses exact
    vectorized per-domain contingency counts for thresholded metrics (accuracy,
    precision, recall, F1, specificity, FPR) and domain-weighted resampling for
    ROC-AUC and PR-AUC.
    """
    yt = np.asarray(y_true, dtype=np.int32)
    ys = np.asarray(y_score, dtype=np.float64)
    yp = (ys >= threshold).astype(np.int32)
    dom_codes, unique_doms = pd.factorize(pd.Series(domains).astype(str))
    n_doms = len(unique_doms)

    # Pre-aggregate per-domain TN/FP/FN/TP counts (exact and instant for any n_bootstrap!)
    tn_d = np.bincount(dom_codes, weights=((yt == 0) & (yp == 0)).astype(np.int32), minlength=n_doms)
    fp_d = np.bincount(dom_codes, weights=((yt == 0) & (yp == 1)).astype(np.int32), minlength=n_doms)
    fn_d = np.bincount(dom_codes, weights=((yt == 1) & (yp == 0)).astype(np.int32), minlength=n_doms)
    tp_d = np.bincount(dom_codes, weights=((yt == 1) & (yp == 1)).astype(np.int32), minlength=n_doms)

    rng = np.random.default_rng(seed)
    boot_metrics: dict[str, list[float]] = {
        "accuracy": [],
        "precision": [],
        "recall": [],
        "f1_score": [],
        "specificity": [],
        "false_positive_rate": [],
        "roc_auc": [],
        "pr_auc": [],
    }

    # For ROC-AUC / PR-AUC, use sample_weight = bootstrap domain multiplicity (exact cluster bootstrap!)
    for _ in range(n_bootstrap):
        sampled_doms = rng.integers(0, n_doms, size=n_doms)
        dom_mult = np.bincount(sampled_doms, minlength=n_doms)

        tn = float(np.dot(dom_mult, tn_d))
        fp = float(np.dot(dom_mult, fp_d))
        fn = float(np.dot(dom_mult, fn_d))
        tp = float(np.dot(dom_mult, tp_d))
        tot = tn + fp + fn + tp

        boot_metrics["accuracy"].append((tp + tn) / tot if tot else 0.0)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        spec = tn / (tn + fp) if (tn + fp) else 0.0
        fpr = fp / (tn + fp) if (tn + fp) else 0.0

        boot_metrics["precision"].append(prec)
        boot_metrics["recall"].append(rec)
        boot_metrics["f1_score"].append(f1)
        boot_metrics["specificity"].append(spec)
        boot_metrics["false_positive_rate"].append(fpr)

        row_weights = dom_mult[dom_codes]
        nz = row_weights > 0
        if yt[nz].min() < yt[nz].max():
            boot_metrics["roc_auc"].append(
                float(roc_auc_score(yt[nz], ys[nz], sample_weight=row_weights[nz]))
            )
            boot_metrics["pr_auc"].append(
                float(average_precision_score(yt[nz], ys[nz], sample_weight=row_weights[nz]))
            )

    lo_q = (alpha / 2.0) * 100.0
    hi_q = (1.0 - alpha / 2.0) * 100.0
    intervals: dict[str, dict[str, float]] = {}
    for k, vals in boot_metrics.items():
        arr = np.asarray(vals, dtype=np.float64)
        intervals[k] = {
            "mean": round(float(np.mean(arr)), 6),
            "ci_lower": round(float(np.percentile(arr, lo_q)), 6),
            "ci_upper": round(float(np.percentile(arr, hi_q)), 6),
        }

    return {
        "method": "domain_grouped_cluster_bootstrap",
        "n_bootstrap": int(n_bootstrap),
        "n_domains": int(n_doms),
        "confidence_level": round(1.0 - alpha, 4),
        "random_seed": int(seed),
        "intervals": intervals,
    }
