"""Classification, threshold, calibration, subgroup, and error evaluation modules."""

from ml.evaluation.calibration_analysis import evaluate_calibration
from ml.evaluation.classification_metrics import (
    compute_binary_classification_metrics,
    domain_grouped_bootstrap_ci,
    get_positive_scores,
    measure_prediction_latency,
)
from ml.evaluation.error_analysis import run_error_analysis
from ml.evaluation.subgroup_analysis import build_subgroup_attributes, run_subgroup_evaluation
from ml.evaluation.threshold_analysis import select_operating_threshold, sweep_thresholds

__all__ = [
    "build_subgroup_attributes",
    "compute_binary_classification_metrics",
    "domain_grouped_bootstrap_ci",
    "evaluate_calibration",
    "get_positive_scores",
    "measure_prediction_latency",
    "run_error_analysis",
    "run_subgroup_evaluation",
    "select_operating_threshold",
    "sweep_thresholds",
]
