"""Canonical single-URL and batch prediction using the shared URL feature extractor."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import numpy as np

from ml.evaluation.classification_metrics import get_positive_scores
from ml.features.feature_validation import validate_feature_dataframe
from ml.features.url_extractor import (
    extract_features_dataframe,
    extract_url_feature_vector,
    extract_url_features,
)
from ml.inference.model_loader import LoadedModelArtifact


def predict_url(
    raw_url: str,
    artifact: LoadedModelArtifact,
    threshold_override: float | None = None,
) -> dict[str, Any]:
    """Predict phishing risk for one raw URL string using the exact training feature pipeline.

    Preserves raw model score semantics without claiming uncalibrated scores are
    real-world probabilities.
    """
    features_dict = extract_url_features(raw_url)
    vec = extract_url_feature_vector(raw_url).reshape(1, -1)
    scores, score_type = get_positive_scores(artifact.pipeline, vec)
    raw_score = float(scores[0])
    thr = artifact.threshold if threshold_override is None else float(threshold_override)
    pred = 1 if raw_score >= thr else 0

    return {
        "model_name": artifact.model_name,
        "model_version": artifact.metadata["model_version"],
        "feature_schema_version": artifact.metadata["feature_schema_version"],
        "predicted_label": pred,
        "predicted_class": "phishing" if pred == 1 else "legitimate",
        "raw_score": round(raw_score, 6),
        "score_type": score_type,
        "operating_threshold": thr,
        "features": features_dict,
    }


def predict_urls_batch(
    urls: Iterable[str],
    artifact: LoadedModelArtifact,
    threshold_override: float | None = None,
) -> dict[str, Any]:
    """Predict phishing risk for a batch of URLs using the exact validated feature schema."""
    url_list = list(urls)
    x_df = extract_features_dataframe(url_list)
    validate_feature_dataframe(x_df, raise_on_error=True)
    x_mat = x_df.to_numpy(dtype=np.float32)

    scores, score_type = get_positive_scores(artifact.pipeline, x_mat)
    thr = artifact.threshold if threshold_override is None else float(threshold_override)
    preds = (scores >= thr).astype(np.int32)

    return {
        "model_name": artifact.model_name,
        "score_type": score_type,
        "operating_threshold": thr,
        "raw_scores": scores,
        "predicted_labels": preds,
        "features_df": x_df,
    }
