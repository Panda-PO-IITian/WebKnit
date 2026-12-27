"""Controlled group-aware hyperparameter search strictly inside the training partition.

Uses ``StratifiedGroupKFold`` grouped by ``registrable_domain`` so validation
folds inside CV also obey zero domain leakage. Designed to run cleanly on a
4-core / 7.33 GB RAM student laptop while keeping every trial logged.
"""

from __future__ import annotations

import gc
import time
from typing import Any

import numpy as np
from sklearn.metrics import average_precision_score, f1_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

from ml.evaluation.classification_metrics import get_positive_scores
from ml.preprocessing.pipelines import build_model_pipeline

# Controlled, documented search spaces per algorithm (Section 8)
SEARCH_SPACES: dict[str, list[dict[str, Any]]] = {
    "logistic_regression": [
        {"C": c, "class_weight": cw}
        for c in (0.01, 0.1, 1.0, 10.0)
        for cw in (None, "balanced")
    ],
    "decision_tree": [
        {"max_depth": d, "min_samples_leaf": leaf, "class_weight": cw}
        for d in (8, 12, 16, 22)
        for leaf in (15, 50)
        for cw in (None, "balanced")
    ],
    "random_forest": [
        {"n_estimators": n, "max_depth": d, "min_samples_leaf": leaf, "max_features": mf}
        for n, d, leaf, mf in (
            (80, 16, 10, "sqrt"),
            (100, 22, 10, "sqrt"),
            (100, 22, 25, "sqrt"),
            (100, 20, 10, 0.5),
            (150, 24, 5, "sqrt"),
        )
    ],
    "knn": [
        {"n_neighbors": k, "weights": w, "metric": m}
        for k, w, m in (
            (5, "uniform", "euclidean"),
            (11, "uniform", "euclidean"),
            (11, "distance", "euclidean"),
            (21, "distance", "euclidean"),
            (35, "distance", "euclidean"),
            (11, "distance", "cosine"),
            (21, "distance", "cosine"),
        )
    ],
    "naive_bayes": [{"var_smoothing": vs} for vs in (1e-9, 1e-7, 1e-5, 1e-3)],
    "svm": [
        {"C": c, "class_weight": cw}
        for c in (0.01, 0.1, 1.0, 10.0)
        for cw in (None, "balanced")
    ],
}


def run_group_cv_search(
    model_name: str,
    x_train: np.ndarray,
    y_train: np.ndarray,
    groups_train: np.ndarray,
    n_splits: int = 3,
    random_state: int = 42,
    n_jobs: int = 4,
    search_space: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run deterministic group-aware cross-validation tuning inside the training split.

    Selects best hyperparameters by mean CV PR-AUC (Average Precision), with
    mean CV F1 and ROC-AUC also logged for full transparency and overfitting checks.
    """
    candidates = search_space if search_space is not None else SEARCH_SPACES[model_name]
    splitter = StratifiedGroupKFold(n_splits=n_splits)
    folds = list(splitter.split(x_train, y_train, groups_train))

    t0 = time.perf_counter()
    trial_records: list[dict[str, Any]] = []
    best_idx = 0
    best_cv_pr_auc = -1.0

    for idx, params in enumerate(candidates):
        trial_t0 = time.perf_counter()
        fold_pr: list[float] = []
        fold_roc: list[float] = []
        fold_f1: list[float] = []
        fold_train_f1: list[float] = []

        for fold_i, (tr_idx, va_idx) in enumerate(folds):
            pipe = build_model_pipeline(
                model_name, params=params, random_state=random_state, n_jobs=n_jobs
            )
            pipe.fit(x_train[tr_idx], y_train[tr_idx])

            va_scores, _ = get_positive_scores(pipe, x_train[va_idx])
            va_preds = pipe.predict(x_train[va_idx])
            fold_pr.append(float(average_precision_score(y_train[va_idx], va_scores)))
            fold_roc.append(float(roc_auc_score(y_train[va_idx], va_scores)))
            fold_f1.append(float(f1_score(y_train[va_idx], va_preds, pos_label=1, zero_division=0)))

            # Quick overfitting check on a deterministic random sample of the training fold
            # (sampling uniformly avoids source-ordered head slices containing only one class)
            tr_check_n = min(20_000, len(tr_idx))
            rng = np.random.default_rng(random_state + idx * 100 + fold_i)
            sample_tr_idx = (
                rng.choice(tr_idx, size=tr_check_n, replace=False)
                if len(tr_idx) > tr_check_n
                else tr_idx
            )
            tr_preds = pipe.predict(x_train[sample_tr_idx])
            fold_train_f1.append(
                float(f1_score(y_train[sample_tr_idx], tr_preds, pos_label=1, zero_division=0))
            )
            del pipe

        gc.collect()
        mean_pr = float(np.mean(fold_pr))
        std_pr = float(np.std(fold_pr))
        mean_roc = float(np.mean(fold_roc))
        mean_f1 = float(np.mean(fold_f1))
        mean_tr_f1 = float(np.mean(fold_train_f1))
        trial_sec = time.perf_counter() - trial_t0

        trial_records.append(
            {
                "trial_index": idx,
                "params": params,
                "cv_pr_auc_mean": round(mean_pr, 6),
                "cv_pr_auc_std": round(std_pr, 6),
                "cv_roc_auc_mean": round(mean_roc, 6),
                "cv_f1_default_mean": round(mean_f1, 6),
                "train_f1_sample_mean": round(mean_tr_f1, 6),
                "overfitting_f1_gap": round(mean_tr_f1 - mean_f1, 6),
                "elapsed_seconds": round(trial_sec, 3),
            }
        )
        if mean_pr > best_cv_pr_auc:
            best_cv_pr_auc = mean_pr
            best_idx = idx

    total_sec = time.perf_counter() - t0
    best_trial = trial_records[best_idx]

    return {
        "model_name": model_name,
        "cv_strategy": f"StratifiedGroupKFold(n_splits={n_splits}, group=registrable_domain)",
        "selection_metric": "cv_pr_auc_mean",
        "num_trials": len(candidates),
        "random_seed": int(random_state),
        "training_rows_used_in_cv": int(len(x_train)),
        "selected_params": best_trial["params"],
        "best_cv_pr_auc_mean": best_trial["cv_pr_auc_mean"],
        "best_cv_pr_auc_std": best_trial["cv_pr_auc_std"],
        "best_cv_roc_auc_mean": best_trial["cv_roc_auc_mean"],
        "best_cv_f1_default_mean": best_trial["cv_f1_default_mean"],
        "best_overfitting_f1_gap": best_trial["overfitting_f1_gap"],
        "total_tuning_seconds": round(total_sec, 3),
        "trials": trial_records,
    }
