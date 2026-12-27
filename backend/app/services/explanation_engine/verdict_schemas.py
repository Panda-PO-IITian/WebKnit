"""Typed Pydantic v2 output schemas for verdicts, explanations, recommendations, and traces."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from backend.app.services.explanation_engine.evidence_models import (
    EvidenceDirection,
    EvidenceLedger,
    EvidenceSourceType,
    EvidenceStatus,
    EvidenceStrength,
    FutureSecurityCheckSlot,
)


class FinalVerdictCode(StrEnum):
    """Six canonical final verdict categories mandated by Section 7."""

    LIKELY_MALICIOUS = "likely_malicious"
    SUSPICIOUS = "suspicious"
    MIXED_SIGNALS = "mixed_signals"
    NO_STRONG_INDICATORS = "no_strong_indicators"
    INSUFFICIENT_INFORMATION = "insufficient_information"
    INVALID_INPUT = "invalid_input"


VERDICT_DISPLAY_LABELS: dict[FinalVerdictCode, str] = {
    FinalVerdictCode.LIKELY_MALICIOUS: "Strong signs of a malicious website",
    FinalVerdictCode.SUSPICIOUS: "This address has suspicious signs",
    FinalVerdictCode.MIXED_SIGNALS: "Some signs are concerning, while others are reassuring",
    FinalVerdictCode.NO_STRONG_INDICATORS: "No strong signs of a threat were found",
    FinalVerdictCode.INSUFFICIENT_INFORMATION: "Not enough information to assess this address",
    FinalVerdictCode.INVALID_INPUT: "Invalid or unsupported web address",
}


class RecommendedActionType(StrEnum):
    """Structured action categories paired strictly with user-safe guidance."""

    AVOID_AND_USE_OFFICIAL_SITE = "avoid_and_use_official_site"
    DO_NOT_ENTER_SENSITIVE_INFO = "do_not_enter_sensitive_info"
    VERIFY_BEFORE_SENSITIVE_ACTION = "verify_before_sensitive_action"
    PROCEED_WITH_STANDARD_CAUTION = "proceed_with_standard_caution"
    VERIFY_INDEPENDENTLY = "verify_independently"
    VERIFY_HOSTED_PAGE_OWNER = "verify_hosted_page_owner"
    RETRY_OR_VERIFY_OFFICIALLY = "retry_or_verify_officially"
    CHECK_ADDRESS_FORMAT = "check_address_format"


class FinalAssessment(BaseModel):
    """Deterministic final verdict block attached to every scan response."""

    model_config = ConfigDict(extra="forbid")

    verdict: FinalVerdictCode
    verdict_label: str
    policy_version: str
    applied_rule_id: str
    has_conflicting_signals: bool = False


class ExplanationOutput(BaseModel):
    """Single polished natural-English explanation per scan (never basic vs. technical modes)."""

    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=20)
    language: str = "en"
    generator_version: str = "explanation_v1"
    evidence_references: list[str] = Field(default_factory=list)


class RecommendedAction(BaseModel):
    """Safe, actionable next step consistent with the final verdict."""

    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=10)
    action_type: RecommendedActionType


class PublicEvidenceSummaryItem(BaseModel):
    """User-safe concise evidence entry exposed in public scan responses."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    source: EvidenceSourceType
    category: str
    reason_code: str
    status: EvidenceStatus
    direction: EvidenceDirection
    strength: EvidenceStrength | None = None
    summary: str
    limitations: list[str] = Field(default_factory=list)


class ExplanationTraceItem(BaseModel):
    """Internal Researcher View mapping from one explanation sentence to backing evidence IDs."""

    model_config = ConfigDict(extra="forbid")

    sentence_index: int = Field(ge=0)
    sentence: str
    evidence_ids: list[str] = Field(default_factory=list)
    reason_codes: list[str] = Field(default_factory=list)
    supports_role: str  # "concerning", "reassuring", "conflict", "limitation", "context", "action", "unavailable"
    limitations: list[str] = Field(default_factory=list)


class SynthesisTimings(BaseModel):
    """Lightweight sub-millisecond timing breakdown for Block 7 synthesis steps."""

    model_config = ConfigDict(extra="forbid")

    evidence_normalization_ms: float
    decision_policy_ms: float
    explanation_generation_ms: float
    total_synthesis_ms: float


class ResearcherInspectionRecord(BaseModel):
    """Internal read-only audit payload for faculty and Researcher View inspection."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    scan_id: str
    verdict: FinalVerdictCode
    verdict_label: str
    policy_version: str
    applied_rule_id: str
    rule_rationale: str
    has_conflicting_signals: bool
    reason_codes: list[str]
    evidence_ledger: EvidenceLedger
    explanation_text: str
    explanation_trace: list[ExplanationTraceItem]
    recommended_action: RecommendedAction
    unavailable_checks: list[str]
    not_requested_checks: list[str]
    model_metadata: dict[str, Any] = Field(default_factory=dict)
    registry_metadata: dict[str, Any] = Field(default_factory=dict)


class SynthesisOutput(BaseModel):
    """Complete output of ``ExplanationEngineService.evaluate(...)``."""

    model_config = ConfigDict(extra="forbid")

    final_assessment: FinalAssessment
    explanation: ExplanationOutput
    recommended_action: RecommendedAction
    supporting_evidence: list[PublicEvidenceSummaryItem]
    reassuring_evidence: list[PublicEvidenceSummaryItem]
    contextual_evidence: list[PublicEvidenceSummaryItem]
    future_security_checks: list[FutureSecurityCheckSlot]
    timings: SynthesisTimings
    researcher_record: ResearcherInspectionRecord
