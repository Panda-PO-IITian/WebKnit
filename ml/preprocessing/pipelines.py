"""Fair, algorithm-appropriate scikit-learn pipeline factories for all six models.

All learned preprocessing (e.g., ``StandardScaler``) lives strictly inside each
scikit-learn ``Pipeline`` so it is fitted exclusively on training folds/splits.
"""

from __future__ import annotations

from typing import Any

from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import GaussianNB
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier

from ml.preprocessing.transformations import FiniteFloat32Transformer

MODEL_NAMES: tuple[str, ...] = (
    "logistic_regression",
    "decision_tree",
    "random_forest",
    "knn",
    "naive_bayes",
    "svm",
)


def get_preprocessing_description(model_name: str) -> list[str]:
    """Return human-readable list of pipeline preprocessing steps for metadata."""
    if model_name in {"logistic_regression", "knn", "svm"}:
        return [
            "FiniteFloat32Transformer (stateless float32 cast + finite guard)",
            "StandardScaler (zero-mean unit-variance scaling fit on training partition only)",
        ]
    if model_name in {"decision_tree", "random_forest"}:
        return [
            "FiniteFloat32Transformer (stateless float32 cast + finite guard; no feature scaling needed for tree splits)",
        ]
    if model_name == "naive_bayes":
        return [
            "FiniteFloat32Transformer (stateless float32 cast + finite guard; GaussianNB estimates per-class mean and variance with var_smoothing)",
        ]
    raise ValueError(f"Unknown model name: {model_name}")


def build_model_pipeline(
    model_name: str,
    params: dict[str, Any] | None = None,
    random_state: int = 42,
    n_jobs: int = 4,
) -> Pipeline:
    """Construct a fresh, unfitted scikit-learn Pipeline for one of the six models."""
    p = dict(params or {})

    if model_name == "logistic_regression":
        clf = LogisticRegression(
            solver="lbfgs",
            max_iter=1000,
            random_state=random_state,
            **p,
        )
        return Pipeline(
            [
                ("to_float32", FiniteFloat32Transformer()),
                ("scaler", StandardScaler()),
                ("classifier", clf),
            ]
        )

    if model_name == "decision_tree":
        clf = DecisionTreeClassifier(random_state=random_state, **p)
        return Pipeline(
            [
                ("to_float32", FiniteFloat32Transformer()),
                ("classifier", clf),
            ]
        )

    if model_name == "random_forest":
        clf = RandomForestClassifier(
            random_state=random_state,
            n_jobs=n_jobs,
            **p,
        )
        return Pipeline(
            [
                ("to_float32", FiniteFloat32Transformer()),
                ("classifier", clf),
            ]
        )

    if model_name == "knn":
        # In 36-dimensional feature space, brute-force BLAS distance computation is
        # significantly faster and more predictable than KD-tree/Ball-tree indexing.
        clf = KNeighborsClassifier(algorithm="brute", n_jobs=n_jobs, **p)
        return Pipeline(
            [
                ("to_float32", FiniteFloat32Transformer()),
                ("scaler", StandardScaler()),
                ("classifier", clf),
            ]
        )

    if model_name == "naive_bayes":
        clf = GaussianNB(**p)
        return Pipeline(
            [
                ("to_float32", FiniteFloat32Transformer()),
                ("classifier", clf),
            ]
        )

    if model_name == "svm":
        clf = LinearSVC(
            dual=False,
            max_iter=3000,
            random_state=random_state,
            **p,
        )
        return Pipeline(
            [
                ("to_float32", FiniteFloat32Transformer()),
                ("scaler", StandardScaler()),
                ("classifier", clf),
            ]
        )

    raise ValueError(f"Unsupported model_name '{model_name}'. Expected one of {MODEL_NAMES}.")
