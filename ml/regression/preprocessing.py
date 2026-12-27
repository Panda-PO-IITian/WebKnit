"""Training-only preprocessing pipelines for supplementary cybersecurity regression."""

from __future__ import annotations

import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

from ml.regression.dataset_audit import ALLOWED_CATEGORICAL_FEATURES, ALLOWED_NUMERIC_FEATURES


def _safe_log1p(x: np.ndarray) -> np.ndarray:
    """Apply ``log1p`` cleanly to nonnegative structural counts/payload/header features."""
    arr = np.asarray(x, dtype=np.float64)
    return np.log1p(np.maximum(arr, 0.0))


def build_regression_preprocessor(
    numeric_cols: tuple[str, ...] = ALLOWED_NUMERIC_FEATURES,
    categorical_cols: tuple[str, ...] = ALLOWED_CATEGORICAL_FEATURES,
) -> ColumnTransformer:
    """Build an unfitted ColumnTransformer (log1p + StandardScaler on numeric; OHE on categorical)."""
    num_pipe = Pipeline(
        steps=[
            ("safe_log1p", FunctionTransformer(_safe_log1p, feature_names_out="one-to-one")),
            ("scaler", StandardScaler()),
        ]
    )
    cat_pipe = OneHotEncoder(handle_unknown="ignore", sparse_output=False)
    return ColumnTransformer(
        transformers=[
            ("num", num_pipe, list(numeric_cols)),
            ("cat", cat_pipe, list(categorical_cols)),
        ],
        remainder="drop",
    )


def get_transformed_feature_names(preprocessor: ColumnTransformer) -> list[str]:
    """Return clean human-readable feature names from a fitted regression preprocessor."""
    raw_names = preprocessor.get_feature_names_out()
    return [str(n).replace("num__", "").replace("cat__", "") for n in raw_names]
