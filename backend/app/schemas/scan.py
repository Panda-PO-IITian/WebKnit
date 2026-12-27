"""Pydantic v2 request and response contracts for single and batch offline URL scans.

Architectural invariant:
    ML evidence (Block 3) and domain-intelligence evidence (Block 5) remain
    strictly independent fields; neither service mutates the other's outputs.
    Block 7's separate ``ExplanationEngineService`` synthesizes those independent
    outputs into ``final_assessment``, one natural-English ``explanation``,
    user-safe evidence summaries, and a safe ``recommended_action`` without
    exposing internal debug traces or probability percentages.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from backend.app.schemas.common import ComponentStatus, ScanExecutionStatus
from backend.app.services.domain_intelligence.schemas import (
    AnalysisMetadata,
    AnalysisStatus,
    BrandAnalysisResult,
    DomainAnalysisResult,
    EvidenceCategory,
    EvidenceItem,
    HostingAnalysisResult,
    IdnAnalysisResult,
    OfficialDomainResult,
)
from backend.app.services.explanation_engine.evidence_models import FutureSecurityCheckSlot
from backend.app.services.explanation_engine.policy_registry import (
    ACTIVE_EXPLANATION_VERSION,
    ACTIVE_POLICY_VERSION,
)
from backend.app.services.explanation_engine.verdict_schemas import (
    ExplanationOutput,
    FinalAssessment,
    PublicEvidenceSummaryItem,
    RecommendedAction,
)
from backend.app.services.live_security.schemas import (
    LiveCheckOptions,
    LiveSecurityResultBundle,
)

SCORE_SEMANTICS_UNCALIBRATED = "benchmark_relative_uncalibrated_model_score"


class URLScanRequest(BaseModel):
    """Single URL scan request (strictly offline by default; opt-in live checks)."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"url": "https://example.com/login"}]},
    )

    url: str = Field(
        ...,
        description="URL string to analyze (HTTP, HTTPS, or bare host/path for offline mode).",
    )
    live_checks: LiveCheckOptions = Field(
        default_factory=LiveCheckOptions,
        description="Opt-in Block 8 live security checks; every check defaults to false (strictly offline).",
    )
    third_party_url_sharing_consent: bool = Field(
        default=False,
        description=(
            "Explicit consent required before WebKnit will transmit a URL to any external "
            "threat-intelligence provider (default false)."
        ),
    )


class BatchURLScanRequest(BaseModel):
    """Bounded batch URL scan request (max 20 offline; stricter max 5 when live checks enabled)."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "urls": [
                        "https://www.paypal.com/login",
                        "https://paypal-secure-login.example/verify",
                    ]
                }
            ]
        },
    )

    urls: list[str] = Field(
        ...,
        min_length=1,
        description="Ordered list of URL strings to scan (max 20 offline; max 5 when live checks are requested).",
    )
    live_checks: LiveCheckOptions = Field(
        default_factory=LiveCheckOptions,
        description="Opt-in Block 8 live security checks; every check defaults to false.",
    )
    third_party_url_sharing_consent: bool = Field(
        default=False,
        description="Explicit consent required before transmitting URLs to external threat-intelligence providers.",
    )


class ModelEvidenceResponse(BaseModel):
    """Independent Statistical ML evidence output from the provisional Random Forest."""

    model_config = ConfigDict(extra="forbid")

    status: ComponentStatus
    model_name: str
    model_version: str | None = None
    feature_schema_version: str | None = None
    feature_count: int | None = None
    predicted_class: int | None = Field(
        default=None,
        description="Binary prediction (0 = legitimate / benign, 1 = phishing). Separate from final verdict.",
    )
    predicted_label: str | None = Field(
        default=None,
        description="Human-readable class label ('legitimate' or 'phishing') for the model prediction alone.",
    )
    raw_score: float | None = Field(
        default=None,
        description="Uncalibrated raw Random Forest vote score relative to benchmark training prevalence.",
    )
    score_semantics: str = SCORE_SEMANTICS_UNCALIBRATED
    calibrated_probability: bool = False
    operating_threshold: float | None = None
    artifact_integrity_verified: bool = False
    latency_ms: float | None = None
    error_code: str | None = None
    error_message: str | None = None
    limitations: list[str] = Field(default_factory=list)


class DomainEvidenceBlock(BaseModel):
    """Independent Block 5 Domain Intelligence evidence block preserving original schemas."""

    model_config = ConfigDict(extra="forbid")

    status: ComponentStatus
    analysis_status: AnalysisStatus | None = None
    primary_evidence_category: EvidenceCategory | None = None
    domain_analysis: DomainAnalysisResult | None = None
    official_domain: OfficialDomainResult | None = None
    brand_analysis: BrandAnalysisResult | None = None
    idn_analysis: IdnAnalysisResult | None = None
    hosting_analysis: HostingAnalysisResult | None = None
    evidence: list[EvidenceItem] = Field(default_factory=list)
    metadata: AnalysisMetadata | None = None
    latency_ms: float | None = None
    error_code: str | None = None
    error_message: str | None = None


class ScanTimings(BaseModel):
    """Measured per-component execution latencies in milliseconds."""

    model_config = ConfigDict(extra="forbid")

    total_ms: float
    normalization_ms: float
    ml_inference_ms: float | None = None
    domain_intelligence_ms: float | None = None
    live_security_total_ms: float | None = None
    evidence_normalization_ms: float | None = None
    decision_policy_ms: float | None = None
    explanation_generation_ms: float | None = None
    synthesis_total_ms: float | None = None


class ScanMetadata(BaseModel):
    """Version and scope metadata attached to every scan response."""

    model_config = ConfigDict(extra="forbid")

    model_version: str | None = None
    registry_version: str | None = None
    shared_hosting_registry_version: str | None = None
    analyzer_version: str | None = None
    feature_schema_version: str | None = None
    policy_version: str = ACTIVE_POLICY_VERSION
    explanation_generator_version: str = ACTIVE_EXPLANATION_VERSION
    score_semantics: str = SCORE_SEMANTICS_UNCALIBRATED
    offline_analysis: bool = True
    contains_final_verdict: bool = True
    external_providers_contacted: list[str] = Field(default_factory=list)
    verdict_notice: str = (
        "WebKnit combines independent ML, domain-intelligence, and any explicitly requested "
        "live security evidence under risk_policy_v2 to produce this final assessment and "
        "natural-English explanation. Live network checks are strictly opt-in and disabled "
        "by default."
    )


class URLScanResponse(BaseModel):
    """Complete structured response for ``POST /api/v1/scan`` (Blocks 6–8)."""

    model_config = ConfigDict(extra="forbid")

    scan_id: str
    schema_version: str = "1.2"
    status: ScanExecutionStatus
    submitted_url: str
    normalized_url: str | None = None
    checked_at_utc: str
    model_evidence: ModelEvidenceResponse
    domain_evidence: DomainEvidenceBlock
    live_security: LiveSecurityResultBundle | None = None
    future_security_checks: list[FutureSecurityCheckSlot] = Field(default_factory=list)
    final_assessment: FinalAssessment
    explanation: ExplanationOutput
    supporting_evidence: list[PublicEvidenceSummaryItem] = Field(default_factory=list)
    reassuring_evidence: list[PublicEvidenceSummaryItem] = Field(default_factory=list)
    contextual_evidence: list[PublicEvidenceSummaryItem] = Field(default_factory=list)
    recommended_action: RecommendedAction
    timings: ScanTimings
    checks_performed: list[str]
    checks_not_performed: list[str]
    metadata: ScanMetadata


class BatchScanItemResult(BaseModel):
    """Per-item status, verdict, explanation, and optional scan payload inside a batch response."""

    model_config = ConfigDict(extra="forbid")

    index: int
    scan_id: str
    submitted_url: str
    status: ScanExecutionStatus
    error_code: str | None = None
    error_message: str | None = None
    final_assessment: FinalAssessment | None = None
    explanation: ExplanationOutput | None = None
    recommended_action: RecommendedAction | None = None
    result: URLScanResponse | None = None


class BatchURLScanResponse(BaseModel):
    """Ordered response for ``POST /api/v1/scan/batch`` with zero server-side retention."""

    model_config = ConfigDict(extra="forbid")

    batch_id: str
    schema_version: str = "1.2"
    checked_at_utc: str
    total_submitted: int
    succeeded_count: int
    partial_count: int
    failed_count: int
    aggregate_processing_ms: float
    max_batch_size: int
    policy_version: str = ACTIVE_POLICY_VERSION
    history_retained: bool = False
    offline_analysis: bool = True
    contains_final_verdict: bool = True
    items: list[BatchScanItemResult]
