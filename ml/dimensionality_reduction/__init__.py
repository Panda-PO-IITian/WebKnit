"""Principal Component Analysis (PCA) pipelines, evaluation, and visualization for WebKnit."""

from ml.dimensionality_reduction.pca_evaluation import (
    build_loading_table,
    compute_feature_component_correlations,
    run_pca_classification_comparison,
)
from ml.dimensionality_reduction.pca_pipeline import (
    DISTRIBUTION_AWARE_LOG1P_FEATURES,
    PREPROCESSING_MODES,
    SelectiveLog1pTransformer,
    build_pca_classification_pipeline,
    build_pca_preprocessing_pipeline,
    fit_pca_experiment,
    get_feature_treatment_table,
)
from ml.dimensionality_reduction.pca_visualization import render_pca_charts

__all__ = [
    "DISTRIBUTION_AWARE_LOG1P_FEATURES",
    "PREPROCESSING_MODES",
    "SelectiveLog1pTransformer",
    "build_loading_table",
    "build_pca_classification_pipeline",
    "build_pca_preprocessing_pipeline",
    "compute_feature_component_correlations",
    "fit_pca_experiment",
    "get_feature_treatment_table",
    "render_pca_charts",
    "run_pca_classification_comparison",
]
