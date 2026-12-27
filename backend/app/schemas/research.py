"""Pydantic v2 response schemas for read-only Researcher Dashboard API endpoints.

All research endpoints serve validated, precomputed JSON/CSV artifacts generated
in Blocks 2–5. Missing or unreadable files are surfaced honestly as ``unavailable``
rather than replaced with fabricated zero values.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ResearchArtifactStatus(StrEnum):
    """Availability status of precomputed research artifacts."""

    AVAILABLE = "available"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"


class ResearchSourceMeta(BaseModel):
    """Provenance metadata for one loaded research artifact."""

    model_config = ConfigDict(extra="forbid")

    artifact_id: str
    status: ResearchArtifactStatus
    schema_version: str | None = None
    generated_at_utc: str | None = None
    note: str | None = None


class ResearchOverviewResponse(BaseModel):
    """Response for ``GET /api/v1/research/overview``."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    status: ResearchArtifactStatus
    corpus_version: str | None = None
    feature_schema_version: str | None = None
    feature_count: int | None = None
    split_id: str | None = None
    provisional_production_candidate: str | None = None
    total_audited_dataset_tables: int | None = None
    total_trained_classifiers: int | None = None
    verified_brand_count: int | None = None
    verified_official_domain_count: int | None = None
    shared_hosting_provider_count: int | None = None
    key_findings: dict[str, Any] = Field(default_factory=dict)
    sources: list[ResearchSourceMeta] = Field(default_factory=list)


class ResearchDatasetResponse(BaseModel):
    """Response for ``GET /api/v1/research/dataset``."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    status: ResearchArtifactStatus
    total_dataset_tables: int | None = None
    psl_provenance: dict[str, Any] = Field(default_factory=dict)
    datasets: list[dict[str, Any]] = Field(default_factory=list)
    quality_audit: dict[str, Any] = Field(default_factory=dict)
    lineage_summary: dict[str, Any] = Field(default_factory=dict)
    sources: list[ResearchSourceMeta] = Field(default_factory=list)


class ResearchModelsResponse(BaseModel):
    """Response for ``GET /api/v1/research/models`` (six-model comparison)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    status: ResearchArtifactStatus
    corpus_version: str | None = None
    feature_schema_version: str | None = None
    split_id: str | None = None
    selection_decision: dict[str, Any] = Field(default_factory=dict)
    baselines_validation: dict[str, Any] = Field(default_factory=dict)
    baselines_test: dict[str, Any] = Field(default_factory=dict)
    models_validation: dict[str, Any] = Field(default_factory=dict)
    models_test: dict[str, Any] = Field(default_factory=dict)
    external_benchmark_url_phish_v2: dict[str, Any] = Field(default_factory=dict)
    hyperparameter_tuning: dict[str, Any] = Field(default_factory=dict)
    sources: list[ResearchSourceMeta] = Field(default_factory=list)


class ResearchMetricsResponse(BaseModel):
    """Response for ``GET /api/v1/research/metrics`` (calibration, thresholds, subgroups)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    status: ResearchArtifactStatus
    selected_model_filter: str | None = None
    calibration: dict[str, Any] = Field(default_factory=dict)
    threshold_analysis: dict[str, Any] = Field(default_factory=dict)
    subgroup_evaluation: dict[str, Any] = Field(default_factory=dict)
    external_benchmark: dict[str, Any] = Field(default_factory=dict)
    sources: list[ResearchSourceMeta] = Field(default_factory=list)


class ResearchPCAResponse(BaseModel):
    """Response for ``GET /api/v1/research/pca`` (research-only dimensionality reduction)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    status: ResearchArtifactStatus
    research_only_boundary_notice: str = (
        "PCA outputs are strictly offline research analyses and are never used in the live "
        "phishing classification inference pipeline."
    )
    pca_analysis: dict[str, Any] = Field(default_factory=dict)
    pca_classification_comparison: dict[str, Any] = Field(default_factory=dict)
    sources: list[ResearchSourceMeta] = Field(default_factory=list)


class ResearchClusteringResponse(BaseModel):
    """Response for ``GET /api/v1/research/clustering`` (research-only K-Means & DBSCAN)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    status: ResearchArtifactStatus
    research_only_boundary_notice: str = (
        "K-Means and DBSCAN clustering outputs are strictly unsupervised offline research "
        "explorations and are never connected to live URL scanning or verdicts."
    )
    kmeans: dict[str, Any] = Field(default_factory=dict)
    dbscan: dict[str, Any] = Field(default_factory=dict)
    sources: list[ResearchSourceMeta] = Field(default_factory=list)


class ResearchRegressionResponse(BaseModel):
    """Response for ``GET /api/v1/research/regression`` (separate UCI RT-IoT2022 study)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    status: ResearchArtifactStatus
    supplementary_study_separation_notice: str = (
        "This regression experiment is an independent supplementary Statistical ML study on "
        "UCI RT-IoT2022 (ID 942, CC BY 4.0) predicting network flow duration. It is completely "
        "separate from WebKnit's phishing URL corpus and never informs live phishing verdicts."
    )
    port_grouping_limitation_note: str = (
        "Records were split via GroupShuffleSplit on id.orig_p (originating transport-layer source "
        "port) because UCI RT-IoT2022 omits host IP addresses, MAC addresses, and capture timestamps. "
        "Zero port overlap across splits is strictly a port-reuse heuristic (1,880 ports span multiple "
        "Attack_type classes) and does NOT prove host-level or endpoint independence."
    )
    dataset_audit: dict[str, Any] = Field(default_factory=dict)
    regression_results: dict[str, Any] = Field(default_factory=dict)
    sources: list[ResearchSourceMeta] = Field(default_factory=list)


class ErrorSamplePage(BaseModel):
    """Bounded, paginated sample of historical champion test/validation error rows."""

    model_config = ConfigDict(extra="forbid")

    split: str
    error_type_filter: str | None = None
    total_rows: int
    page: int
    page_size: int
    total_pages: int
    items: list[dict[str, Any]] = Field(default_factory=list)


class ResearchExplainabilityResponse(BaseModel):
    """Response for ``GET /api/v1/research/explainability`` (feature importance & error analysis)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    status: ResearchArtifactStatus
    feature_importance: dict[str, Any] = Field(default_factory=dict)
    feature_quality_summary: dict[str, Any] = Field(default_factory=dict)
    error_analysis: dict[str, Any] = Field(default_factory=dict)
    error_samples: ErrorSamplePage | None = None
    sources: list[ResearchSourceMeta] = Field(default_factory=list)
