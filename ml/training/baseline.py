"""Simple DummyClassifier baselines to establish non-trivial learning floors."""

from __future__ import annotations

import time
from typing import Any

import numpy as np
from sklearn.dummy import DummyClassifier


def fit_and_score_dummy_baselines(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_eval: np.ndarray,
    random_state: int = 42,
) -> dict[str, dict[str, Any]]:
    """Train majority-class and stratified DummyClassifier baselines on training data."""
    strategies = {
        "dummy_most_frequent": DummyClassifier(strategy="most_frequent"),
        "dummy_stratified": DummyClassifier(strategy="stratified", random_state=random_state),
    }
    outputs: dict[str, dict[str, Any]] = {}
    for name, clf in strategies.items():
        t0 = time.perf_counter()
        clf.fit(x_train, y_train)
        train_sec = time.perf_counter() - t0

        t1 = time.perf_counter()
        y_pred = clf.predict(x_eval)
        probs = clf.predict_proba(x_eval)
        pos_idx = int(np.where(clf.classes_ == 1)[0][0])
        y_score = probs[:, pos_idx]
        pred_sec = time.perf_counter() - t1

        outputs[name] = {
            "estimator": clf,
            "strategy": clf.strategy,
            "train_time_seconds": round(train_sec, 4),
            "eval_predict_time_seconds": round(pred_sec, 4),
            "y_pred": y_pred.astype(np.int32),
            "y_score": y_score.astype(np.float64),
        }
    return outputs
