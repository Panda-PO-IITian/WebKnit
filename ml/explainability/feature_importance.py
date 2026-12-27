"""Extract native model feature importances and validation permutation importances."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.inspection import permutation_importance
from sklearn.pipeline import Pipeline

from ml.features.feature_schema import FEATURE_NAMES


def extract_native_feature_importance(
    model_name: str,
    pipeline: Pipeline,
) -> dict[str, Any]:
    """Extract interpretable native feature weights/importances from a fitted Pipeline."""
    clf = pipeline.named_steps["classifier"]
    names = list(FEATURE_NAMES)

    if hasattr(clf, "feature_importances_"):
        vals = np.asarray(clf.feature_importances_, dtype=np.float64)
        ranked = sorted(
            [
                {"feature": n, "importance": round(float(v), 6), "direction": "nonlinear"}
                for n, v in zip(names, vals, strict=True)
            ],
            key=lambda d: -abs(d["importance"]),
        )
        return {
            "model_name": model_name,
            "method": "mean_decrease_in_impurity_gini",
            "features": ranked,
        }

    if hasattr(clf, "coef_"):
        coefs = np.asarray(clf.coef_, dtype=np.float64).ravel()
        ranked = sorted(
            [
                {
                    "feature": n,
                    "coefficient": round(float(c), 6),
                    "importance": round(float(abs(c)), 6),
                    "direction": "increases_phishing_score" if c >= 0 else "decreases_phishing_score",
                }
                for n, c in zip(names, coefs, strict=True)
            ],
            key=lambda d: -d["importance"],
        )
        return {
            "model_name": model_name,
            "method": "standardized_linear_coefficient_magnitude",
            "features": ranked,
        }

    if hasattr(clf, "theta_") and hasattr(clf, "var_"):
        # GaussianNB standardized effect size between class 1 (phishing) and class 0 (legitimate)
        theta = np.asarray(clf.theta_, dtype=np.float64)
        var = np.asarray(clf.var_, dtype=np.float64)
        classes = list(clf.classes_)
        i0 = classes.index(0)
        i1 = classes.index(1)
        pooled_sd = np.sqrt(0.5 * (var[i0] + var[i1]) + 1e-12)
        effect = (theta[i1] - theta[i0]) / pooled_sd
        ranked = sorted(
            [
                {
                    "feature": n,
                    "standardized_mean_diff": round(float(e), 6),
                    "importance": round(float(abs(e)), 6),
                    "direction": "higher_in_phishing" if e >= 0 else "higher_in_legitimate",
                }
                for n, e in zip(names, effect, strict=True)
            ],
            key=lambda d: -d["importance"],
        )
        return {
            "model_name": model_name,
            "method": "gaussian_nb_standardized_class_mean_difference",
            "features": ranked,
        }

    return {
        "model_name": model_name,
        "method": "none_native_use_permutation_importance",
        "features": [],
    }


def compute_validation_permutation_importance(
    pipeline: Pipeline,
    x_val: np.ndarray,
    y_val: np.ndarray,
    sample_size: int = 15_000,
    n_repeats: int = 5,
    random_state: int = 42,
    n_jobs: int = 2,
) -> list[dict[str, Any]]:
    """Compute bounded-sample permutation importance (PR-AUC drop) on validation data."""
    rng = np.random.default_rng(random_state)
    if len(y_val) > sample_size:
        idx = rng.choice(len(y_val), size=sample_size, replace=False)
        xv, yv = x_val[idx], y_val[idx]
    else:
        xv, yv = x_val, y_val

    res = permutation_importance(
        pipeline,
        xv,
        yv,
        scoring="average_precision",
        n_repeats=n_repeats,
        random_state=random_state,
        n_jobs=n_jobs,
    )
    ranked = sorted(
        [
            {
                "feature": name,
                "pr_auc_drop_mean": round(float(m), 6),
                "pr_auc_drop_std": round(float(s), 6),
            }
            for name, m, s in zip(
                FEATURE_NAMES, res.importances_mean, res.importances_std, strict=True
            )
        ],
        key=lambda d: -d["pr_auc_drop_mean"],
    )
    return ranked
