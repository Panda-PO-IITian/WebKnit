"""Supplementary cybersecurity regression research module (UCI RT-IoT2022) for WebKnit Block 4.

Completely separate from WebKnit's binary phishing URL corpus and never connected
to WebKnit's live phishing verdict.
"""

from ml.regression.dataset_audit import (
    ALLOWED_CATEGORICAL_FEATURES,
    ALLOWED_NUMERIC_FEATURES,
    EXCLUDED_LEAKAGE_AND_METADATA_COLS,
    REGRESSION_TARGET_NAME,
    assert_no_target_leakage,
    audit_and_prepare_rt_iot2022,
)
from ml.regression.preprocessing import build_regression_preprocessor, get_transformed_feature_names
from ml.regression.regression_analysis import extract_linear_coefficients, render_regression_charts
from ml.regression.regression_metrics import (
    compute_regression_metrics,
    compute_residual_diagnostics,
)
from ml.regression.train_regressors import run_regression_research

__all__ = [
    "ALLOWED_CATEGORICAL_FEATURES",
    "ALLOWED_NUMERIC_FEATURES",
    "EXCLUDED_LEAKAGE_AND_METADATA_COLS",
    "REGRESSION_TARGET_NAME",
    "assert_no_target_leakage",
    "audit_and_prepare_rt_iot2022",
    "build_regression_preprocessor",
    "compute_regression_metrics",
    "compute_residual_diagnostics",
    "extract_linear_coefficients",
    "get_transformed_feature_names",
    "render_regression_charts",
    "run_regression_research",
]
