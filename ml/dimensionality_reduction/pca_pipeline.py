"""Training-only-fitted PCA preprocessing and dimensionality-reduction pipelines.

All learned transformers (scalers and PCA eigenvectors) are fit strictly on the
locked training partition without using class labels. Validation matrices are
only transformed via already-fitted training pipelines.
"""

from __future__ import annotations

import time
from typing import Any

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.decomposition import PCA
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler, StandardScaler

from ml.features.feature_schema import FEATURE_BY_NAME, FEATURE_NAMES
from ml.preprocessing.pipelines import build_model_pipeline
from ml.preprocessing.transformations import FiniteFloat32Transformer

PREPROCESSING_MODES: tuple[str, ...] = (
    "standard_scaled",
    "robust_scaled",
    "distribution_aware",
)

# Strictly nonnegative, heavily right-skewed count & length features selected for
# Experiment C (distribution-aware log1p before StandardScaler).
# Binary indicators ({0, 1}), bounded [0, 1] ratios, [0, 8] Shannon entropies,
# and near-symmetric structural counts/means are NEVER log1p-transformed.
DISTRIBUTION_AWARE_LOG1P_FEATURES: tuple[str, ...] = (
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "fragment_length",
    "path_segment_count",
    "query_param_count",
    "url_digit_count",
    "hostname_digit_count",
    "url_hyphen_count",
    "url_dot_count",
    "special_char_count",
    "at_symbol_count",
    "percent_encoded_count",
    "hostname_hyphen_count",
    "max_hostname_label_length",
    "suspicious_keyword_count",
    "suspicious_keyword_in_host",
)

_LOG1P_INDEX_TUPLE: tuple[int, ...] = tuple(
    FEATURE_NAMES.index(name) for name in DISTRIBUTION_AWARE_LOG1P_FEATURES
)


class SelectiveLog1pTransformer(BaseEstimator, TransformerMixin):
    """Apply ``np.log1p`` strictly to documented nonnegative right-skewed count/length columns.

    Stateless transformation that leaves binary flags, ratios, entropies, and
    moderately symmetric features untouched.
    """

    def __init__(self, column_indices: tuple[int, ...] = _LOG1P_INDEX_TUPLE) -> None:
        self.column_indices = column_indices

    def fit(self, X: Any, y: Any = None) -> SelectiveLog1pTransformer:  # noqa: N803
        arr = np.asarray(X, dtype=np.float32)
        if arr.ndim != 2:
            raise ValueError(f"Expected 2D array, got shape {arr.shape}")
        self.n_features_in_ = arr.shape[1]
        return self

    def transform(self, X: Any) -> np.ndarray:  # noqa: N803
        arr = np.asarray(X, dtype=np.float32).copy()
        idx = list(self.column_indices)
        if np.any(arr[:, idx] < 0):
            raise ValueError("SelectiveLog1pTransformer received negative values in nonnegative columns.")
        arr[:, idx] = np.log1p(arr[:, idx])
        return arr


def get_feature_treatment_table() -> list[dict[str, Any]]:
    """Return complete documentation of how each of the 36 features is treated across Experiments A–C."""
    log_set = set(DISTRIBUTION_AWARE_LOG1P_FEATURES)
    rows: list[dict[str, Any]] = []
    for name in FEATURE_NAMES:
        spec = FEATURE_BY_NAME[name]
        if spec.is_binary:
            ftype = "binary_indicator"
            c_treat = "StandardScaler only (binary untouched by log1p)"
        elif spec.max_value == 1.0:
            ftype = "bounded_ratio"
            c_treat = "StandardScaler only (ratio untouched by log1p)"
        elif spec.max_value == 8.0:
            ftype = "shannon_entropy"
            c_treat = "StandardScaler only (entropy untouched by log1p)"
        elif name in log_set:
            ftype = "skewed_nonnegative_count_or_length"
            c_treat = "log1p -> StandardScaler"
        else:
            ftype = "low_skew_structural_measure"
            c_treat = "StandardScaler only (low skew; linear scale preserved)"

        rows.append(
            {
                "feature": name,
                "group": spec.group,
                "feature_type": ftype,
                "experiment_a_standard": "StandardScaler",
                "experiment_b_robust": "RobustScaler (median/IQR)",
                "experiment_c_distribution_aware": c_treat,
            }
        )
    return rows


def build_pca_preprocessing_pipeline(preprocessing_mode: str) -> Pipeline:
    """Build an unfitted training-only preprocessing pipeline for PCA or clustering."""
    if preprocessing_mode == "standard_scaled":
        return Pipeline(
            steps=[
                ("finite_float32", FiniteFloat32Transformer()),
                ("scaler", StandardScaler()),
            ]
        )
    if preprocessing_mode == "robust_scaled":
        return Pipeline(
            steps=[
                ("finite_float32", FiniteFloat32Transformer()),
                ("scaler", RobustScaler(with_centering=True, with_scaling=True)),
            ]
        )
    if preprocessing_mode == "distribution_aware":
        return Pipeline(
            steps=[
                ("finite_float32", FiniteFloat32Transformer()),
                ("selective_log1p", SelectiveLog1pTransformer()),
                ("scaler", StandardScaler()),
            ]
        )
    raise ValueError(
        f"Unsupported preprocessing_mode '{preprocessing_mode}'. Expected one of {PREPROCESSING_MODES}."
    )


def components_for_variance_targets(
    cumulative_variance: np.ndarray,
    targets: tuple[float, ...] = (0.80, 0.90, 0.95),
) -> dict[str, int]:
    """Determine minimum component count achieving each cumulative variance threshold."""
    out: dict[str, int] = {}
    for t in targets:
        idx = int(np.searchsorted(cumulative_variance, t, side="left")) + 1
        out[f"var_{int(round(t * 100))}"] = min(idx, len(cumulative_variance))
    return out


def fit_pca_experiment(
    x_train: np.ndarray,
    x_val: np.ndarray | None = None,
    preprocessing_mode: str = "standard_scaled",
    random_state: int = 42,
) -> dict[str, Any]:
    """Fit preprocessing + full-rank PCA strictly on ``x_train`` (unsupervised, zero labels).

    Returns fitted pipeline, explained variance diagnostics, eigenvalues, component
    counts for 80%/90%/95% cumulative variance, and (if ``x_val`` provided) the
    transformed validation projection plus validation reconstruction variance check.
    """
    t0 = time.perf_counter()
    prep = build_pca_preprocessing_pipeline(preprocessing_mode)
    x_tr_scaled = prep.fit_transform(x_train)

    n_features = x_tr_scaled.shape[1]
    pca = PCA(n_components=n_features, svd_solver="full", random_state=random_state)
    pca.fit(x_tr_scaled)
    fit_sec = time.perf_counter() - t0

    evr = pca.explained_variance_ratio_.astype(np.float64)
    cum_evr = np.cumsum(evr)
    eigenvalues = pca.explained_variance_.astype(np.float64)
    k_targets = components_for_variance_targets(cum_evr)
    kaiser_count = int(np.sum(eigenvalues >= 1.0))

    pipe = Pipeline(steps=[*prep.steps, ("pca", pca)])

    result: dict[str, Any] = {
        "preprocessing_mode": preprocessing_mode,
        "random_state": int(random_state),
        "n_train_rows": int(len(x_train)),
        "n_original_features": int(n_features),
        "fit_time_seconds": round(fit_sec, 4),
        "explained_variance_ratio": [round(float(v), 6) for v in evr],
        "cumulative_explained_variance": [round(float(v), 6) for v in cum_evr],
        "eigenvalues": [round(float(v), 6) for v in eigenvalues],
        "kaiser_eigenvalue_ge_1_count": kaiser_count,
        "components_for_targets": k_targets,
        "variance_at_targets": {
            key: round(float(cum_evr[k - 1]), 6) for key, k in k_targets.items()
        },
        "pipeline": pipe,
        "pca_estimator": pca,
        "preprocessor": prep,
    }

    if x_val is not None:
        t_val = time.perf_counter()
        x_val_scaled = prep.transform(x_val)
        z_val = pca.transform(x_val_scaled).astype(np.float32)
        val_total_var = float(np.sum(np.var(x_val_scaled, axis=0, ddof=1)))
        val_comp_var = np.var(z_val, axis=0, ddof=1)
        val_cum_var_captured = (
            np.cumsum(val_comp_var) / val_total_var if val_total_var > 0 else np.zeros(n_features)
        )
        result["n_val_rows"] = int(len(x_val))
        result["val_transform_time_seconds"] = round(time.perf_counter() - t_val, 4)
        result["val_variance_at_targets"] = {
            key: round(float(val_cum_var_captured[k - 1]), 6) for key, k in k_targets.items()
        }
        result["z_val"] = z_val

    return result


def build_pca_classification_pipeline(
    model_name: str,
    preprocessing_mode: str,
    n_components: int,
    params: dict[str, Any] | None = None,
    random_state: int = 42,
    n_jobs: int = 4,
) -> Pipeline:
    """Build an unfitted ``Preprocessing -> PCA(n_components) -> Classifier`` pipeline.

    Reuses the exact classifier estimator configuration from Block 3's
    ``ml.preprocessing.pipelines.build_model_pipeline`` while replacing the
    upstream feature preprocessor with training-only PCA projection.
    """
    base_pipe = build_model_pipeline(
        model_name, params=params, random_state=random_state, n_jobs=n_jobs
    )
    estimator_step = base_pipe.steps[-1]
    prep = build_pca_preprocessing_pipeline(preprocessing_mode)
    pca_step = ("pca", PCA(n_components=int(n_components), svd_solver="full", random_state=random_state))
    return Pipeline(steps=[*prep.steps, pca_step, estimator_step])
