"""Pydantic v2 schema for ``GET /api/v1/models/current`` without local filesystem paths."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class MetricSnapshot(BaseModel):
    """Compact evaluation metric summary for validation, test, or external benchmark."""

    model_config = ConfigDict(extra="forbid")

    support_total: int
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    specificity: float
    false_positive_rate: float
    roc_auc: float
    pr_auc: float


class CurrentModelResponse(BaseModel):
    """Safe public metadata for the active provisional production ML model."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    status: str  # "ready", "unavailable", "integrity_error"
    model_name: str
    model_version: str | None = None
    role: str = "provisional_production_candidate"
    artifact_integrity_status: str  # "verified", "missing", "sha256_mismatch", "schema_mismatch", "load_error"
    artifact_sha256_prefix: str | None = None
    feature_schema_version: str | None = None
    feature_count: int | None = None
    training_dataset_id: str | None = None
    training_split_id: str | None = None
    positive_class_definition: str | None = None
    operating_threshold: float | None = None
    score_type: str | None = None
    score_semantics: str = "benchmark_relative_uncalibrated_model_score"
    calibrated_probability: bool = False
    training_date_utc: str | None = None
    validation_summary: MetricSnapshot | None = None
    test_summary: MetricSnapshot | None = None
    external_benchmark_summary: MetricSnapshot | None = None
    known_limitations: list[str]
    provisional_notice: str
