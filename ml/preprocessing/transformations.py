"""Stateless numerical safety transformers for scikit-learn pipelines."""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin


class FiniteFloat32Transformer(BaseEstimator, TransformerMixin):
    """Cast numeric feature matrices to compact ``float32`` and guard against NaN/Inf.

    Stateless (no parameters learned from data), keeping memory compact on a
    student laptop while guaranteeing finite numerical inputs inside pipelines.
    """

    def fit(self, X: pd.DataFrame | np.ndarray, y: np.ndarray | None = None) -> FiniteFloat32Transformer:
        arr = np.asarray(X, dtype=np.float32)
        if arr.ndim != 2:
            raise ValueError(f"Expected 2D feature matrix, got shape {arr.shape}")
        self.n_features_in_ = arr.shape[1]
        if isinstance(X, pd.DataFrame):
            self.feature_names_in_ = np.asarray(list(X.columns), dtype=object)
        return self

    def transform(self, X: pd.DataFrame | np.ndarray) -> np.ndarray:
        arr = np.asarray(X, dtype=np.float32)
        if arr.ndim != 2:
            raise ValueError(f"Expected 2D feature matrix, got shape {arr.shape}")
        if hasattr(self, "n_features_in_") and arr.shape[1] != self.n_features_in_:
            raise ValueError(
                f"Expected {self.n_features_in_} features, received {arr.shape[1]}."
            )
        if not np.isfinite(arr).all():
            arr = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)
        return arr
