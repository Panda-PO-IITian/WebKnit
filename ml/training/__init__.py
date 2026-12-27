"""Training, splitting, baseline, and group-CV hyperparameter tuning modules."""

from ml.training.baseline import fit_and_score_dummy_baselines
from ml.training.hyperparameter_search import SEARCH_SPACES, run_group_cv_search
from ml.training.split_manager import (
    APPROVED_TRAINING_SOURCES,
    CORPUS_VERSION,
    EXTERNAL_EVAL_SOURCE,
    assign_domain_stratified_splits,
    build_approved_corpus,
    create_or_load_locked_splits,
    load_external_unseen_benchmark,
    sample_domain_grouped_training_subset,
    verify_split_integrity,
)

__all__ = [
    "APPROVED_TRAINING_SOURCES",
    "CORPUS_VERSION",
    "EXTERNAL_EVAL_SOURCE",
    "SEARCH_SPACES",
    "assign_domain_stratified_splits",
    "build_approved_corpus",
    "create_or_load_locked_splits",
    "fit_and_score_dummy_baselines",
    "load_external_unseen_benchmark",
    "run_group_cv_search",
    "sample_domain_grouped_training_subset",
    "verify_split_integrity",
]
