"""Safe artifact loading and single-source-of-truth URL prediction utilities."""

from ml.inference.model_loader import (
    LoadedModelArtifact,
    load_model_artifact,
    load_model_registry,
    validate_model_metadata,
)
from ml.inference.prediction import predict_url, predict_urls_batch

__all__ = [
    "LoadedModelArtifact",
    "load_model_artifact",
    "load_model_registry",
    "predict_url",
    "predict_urls_batch",
    "validate_model_metadata",
]
