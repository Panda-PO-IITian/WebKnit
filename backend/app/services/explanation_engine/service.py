"""High-level stateless Block 7 Evidence Synthesis, Verdict & Explanation Engine Service.

Orchestrates:
    1. Evidence normalization (``evidence_normalizer.py``)
    2. Evidence interpretation & contradiction detection (``evidence_interpreter.py``)
    3. Deterministic policy evaluation (``decision_policy.py`` — ``risk_policy_v1``)
    4. Safe recommended action generation (``recommendation_generator.py``)
    5. Single natural-English explanation + sentence traceability (``explanation_generator.py``)
    6. Public evidence partitioning (supporting vs. reassuring vs. contextual) and
       read-only Researcher View inspection record construction.

Design invariants:
    * Zero model reloads, zero registry reloads, zero network calls, zero LLM calls,
      zero server-side persistence of submitted URLs.
    * Thread-safe and stateless across concurrent single and batch requests.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from backend.app.services.explanation_engine.decision_policy import evaluate_decision_policy

if TYPE_CHECKING:
    from backend.app.schemas.scan import DomainEvidenceBlock, ModelEvidenceResponse
from backend.app.services.explanation_engine.evidence_interpreter import interpret_evidence_ledger
from backend.app.services.explanation_engine.evidence_models import (
    EvidenceDirection,
    EvidenceLedger,
    EvidenceStatus,
    NormalizedEvidenceItem,
)
from backend.app.services.explanation_engine.evidence_normalizer import normalize_scan_evidence
from backend.app.services.explanation_engine.explanation_generator import generate_explanation
from backend.app.services.explanation_engine.policy_registry import (
    ACTIVE_EXPLANATION_VERSION,
    ACTIVE_POLICY_VERSION,
    PolicyVersionSpec,
    get_active_policy_spec,
)
from backend.app.services.explanation_engine.recommendation_generator import (
    generate_recommended_action,
)
from backend.app.services.explanation_engine.verdict_schemas import (
    PublicEvidenceSummaryItem,
    ResearcherInspectionRecord,
    SynthesisOutput,
    SynthesisTimings,
)


def _to_public_summary(item: NormalizedEvidenceItem) -> PublicEvidenceSummaryItem:
    """Convert an internal ledger record into a safe public evidence summary."""
    return PublicEvidenceSummaryItem(
        evidence_id=item.evidence_id,
        source=item.source,
        category=item.category,
        reason_code=item.reason_code,
        status=item.status,
        direction=item.direction,
        strength=item.strength,
        summary=item.description,
        limitations=list(item.limitations),
    )


def _partition_public_evidence(
    ledger: EvidenceLedger,
) -> tuple[
    list[PublicEvidenceSummaryItem],
    list[PublicEvidenceSummaryItem],
    list[PublicEvidenceSummaryItem],
]:
    """Partition ledger items into user-safe supporting (concerning), reassuring, and contextual lists."""
    supporting: list[PublicEvidenceSummaryItem] = []
    reassuring: list[PublicEvidenceSummaryItem] = []
    contextual: list[PublicEvidenceSummaryItem] = []

    for item in ledger.items:
        pub = _to_public_summary(item)
        if item.direction == EvidenceDirection.CONCERNING:
            supporting.append(pub)
        elif item.direction == EvidenceDirection.REASSURING:
            reassuring.append(pub)
        elif item.status != EvidenceStatus.NOT_REQUESTED:
            contextual.append(pub)

    return (supporting, reassuring, contextual)


class ExplanationEngineService:
    """Stateless, cached, deterministic decision & natural-English explanation engine."""

    def __init__(self) -> None:
        self._policy_spec: PolicyVersionSpec = get_active_policy_spec()

    @property
    def policy_version(self) -> str:
        return ACTIVE_POLICY_VERSION

    @property
    def explanation_version(self) -> str:
        return ACTIVE_EXPLANATION_VERSION

    @property
    def policy_spec(self) -> PolicyVersionSpec:
        return self._policy_spec

    def get_policy_metadata(self) -> dict[str, Any]:
        """Read-only policy metadata for Researcher View inspection."""
        return self._policy_spec.to_public_dict()

    def evaluate(
        self,
        *,
        scan_id: str,
        submitted_url: str,
        normalized_url: str | None,
        checked_at_utc: str | None,
        model_evidence: ModelEvidenceResponse | None,
        domain_evidence: DomainEvidenceBlock | None,
        extra_evidence: list[NormalizedEvidenceItem] | None = None,
        invalid_input_reason: str | None = None,
        policy_version: str = ACTIVE_POLICY_VERSION,
    ) -> SynthesisOutput:
        """Synthesize independent evidence into a final verdict, explanation, and trace."""
        t_total = time.perf_counter()

        # 1. Normalize heterogeneous evidence into canonical EvidenceLedger
        t_norm = time.perf_counter()
        ledger = normalize_scan_evidence(
            scan_id=scan_id,
            submitted_url=submitted_url,
            normalized_url=normalized_url,
            checked_at_utc=checked_at_utc,
            model_evidence=model_evidence,
            domain_evidence=domain_evidence,
            extra_evidence=extra_evidence,
            invalid_input_reason=invalid_input_reason,
        )
        norm_ms = round((time.perf_counter() - t_norm) * 1000.0, 4)

        # 2. Interpret ledger & evaluate deterministic decision policy
        t_policy = time.perf_counter()
        interp = interpret_evidence_ledger(ledger)
        decision = evaluate_decision_policy(ledger, interp, policy_version=policy_version)
        recommendation = generate_recommended_action(decision, interp)
        policy_ms = round((time.perf_counter() - t_policy) * 1000.0, 4)

        # 3. Generate one traced, quality-verified natural-English explanation
        t_expl = time.perf_counter()
        explanation, traces = generate_explanation(
            ledger=ledger,
            interp=interp,
            decision=decision,
            recommendation=recommendation,
        )
        expl_ms = round((time.perf_counter() - t_expl) * 1000.0, 4)

        supporting, reassuring, contextual = _partition_public_evidence(ledger)
        total_ms = round((time.perf_counter() - t_total) * 1000.0, 4)

        model_meta: dict[str, Any] = {}
        if model_evidence is not None:
            model_meta = {
                "model_name": model_evidence.model_name,
                "model_version": model_evidence.model_version,
                "feature_schema_version": model_evidence.feature_schema_version,
                "operating_threshold": model_evidence.operating_threshold,
                "raw_score": model_evidence.raw_score,
                "predicted_class": model_evidence.predicted_class,
                "predicted_label": model_evidence.predicted_label,
                "score_semantics": model_evidence.score_semantics,
                "calibrated_probability": model_evidence.calibrated_probability,
                "status": str(model_evidence.status),
            }

        registry_meta: dict[str, Any] = {}
        if domain_evidence is not None and domain_evidence.metadata is not None:
            registry_meta = {
                "registry_version": domain_evidence.metadata.registry_version,
                "shared_hosting_registry_version": domain_evidence.metadata.shared_hosting_registry_version,
                "analyzer_version": domain_evidence.metadata.analyzer_version,
                "unicode_version": domain_evidence.metadata.unicode_version,
            }

        researcher_record = ResearcherInspectionRecord(
            scan_id=scan_id,
            verdict=decision.verdict,
            verdict_label=decision.verdict_label,
            policy_version=decision.policy_version,
            applied_rule_id=decision.applied_rule_id,
            rule_rationale=decision.rule_rationale,
            has_conflicting_signals=decision.has_conflicting_signals,
            reason_codes=[item.reason_code for item in ledger.items],
            evidence_ledger=ledger,
            explanation_text=explanation.text,
            explanation_trace=traces,
            recommended_action=recommendation,
            unavailable_checks=list(interp.unavailable_checks),
            not_requested_checks=list(interp.not_requested_checks),
            model_metadata=model_meta,
            registry_metadata=registry_meta,
        )

        return SynthesisOutput(
            final_assessment=decision.to_final_assessment(),
            explanation=explanation,
            recommended_action=recommendation,
            supporting_evidence=supporting,
            reassuring_evidence=reassuring,
            contextual_evidence=contextual,
            future_security_checks=ledger.future_check_slots,
            timings=SynthesisTimings(
                evidence_normalization_ms=norm_ms,
                decision_policy_ms=policy_ms,
                explanation_generation_ms=expl_ms,
                total_synthesis_ms=total_ms,
            ),
            researcher_record=researcher_record,
        )
