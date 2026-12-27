"""WebKnit Evidence Synthesis, Final Verdict, and Natural-English Explanation Engine."""

from backend.app.services.explanation_engine.decision_policy import (
    PolicyDecision,
    evaluate_decision_policy,
    evaluate_decision_policy_v1,
    evaluate_decision_policy_v2,
)
from backend.app.services.explanation_engine.evidence_interpreter import (
    InterpretationSummary,
    interpret_evidence_ledger,
)
from backend.app.services.explanation_engine.evidence_models import (
    FUTURE_BLOCK8_SOURCES,
    EvidenceDirection,
    EvidenceLedger,
    EvidenceScope,
    EvidenceSourceType,
    EvidenceStatus,
    EvidenceStrength,
    FutureSecurityCheckSlot,
    NormalizedEvidenceItem,
)
from backend.app.services.explanation_engine.evidence_normalizer import normalize_scan_evidence
from backend.app.services.explanation_engine.explanation_generator import generate_explanation
from backend.app.services.explanation_engine.policy_registry import (
    ACTIVE_EXPLANATION_VERSION,
    ACTIVE_POLICY_VERSION,
    HISTORICAL_POLICY_V1_VERSION,
    POLICY_V1_TO_V2_CHANGELOG,
    PolicyVersionSpec,
    get_active_policy_spec,
    get_policy_v1_spec,
)
from backend.app.services.explanation_engine.reason_code_catalog import (
    REASON_CODE_CATALOG,
    get_reason_definition,
    is_known_reason_code,
)
from backend.app.services.explanation_engine.recommendation_generator import (
    generate_recommended_action,
)
from backend.app.services.explanation_engine.service import ExplanationEngineService
from backend.app.services.explanation_engine.verdict_schemas import (
    VERDICT_DISPLAY_LABELS,
    ExplanationOutput,
    ExplanationTraceItem,
    FinalAssessment,
    FinalVerdictCode,
    PublicEvidenceSummaryItem,
    RecommendedAction,
    RecommendedActionType,
    ResearcherInspectionRecord,
    SynthesisOutput,
    SynthesisTimings,
)

__all__ = [
    "ACTIVE_EXPLANATION_VERSION",
    "ACTIVE_POLICY_VERSION",
    "HISTORICAL_POLICY_V1_VERSION",
    "POLICY_V1_TO_V2_CHANGELOG",
    "EvidenceDirection",
    "EvidenceLedger",
    "EvidenceScope",
    "EvidenceSourceType",
    "EvidenceStatus",
    "EvidenceStrength",
    "ExplanationEngineService",
    "ExplanationOutput",
    "ExplanationTraceItem",
    "FUTURE_BLOCK8_SOURCES",
    "FinalAssessment",
    "FinalVerdictCode",
    "FutureSecurityCheckSlot",
    "InterpretationSummary",
    "NormalizedEvidenceItem",
    "PolicyDecision",
    "PolicyVersionSpec",
    "PublicEvidenceSummaryItem",
    "REASON_CODE_CATALOG",
    "RecommendedAction",
    "RecommendedActionType",
    "ResearcherInspectionRecord",
    "SynthesisOutput",
    "SynthesisTimings",
    "VERDICT_DISPLAY_LABELS",
    "evaluate_decision_policy",
    "evaluate_decision_policy_v1",
    "evaluate_decision_policy_v2",
    "generate_explanation",
    "generate_recommended_action",
    "get_active_policy_spec",
    "get_policy_v1_spec",
    "get_reason_definition",
    "interpret_evidence_ledger",
    "is_known_reason_code",
    "normalize_scan_evidence",
]
