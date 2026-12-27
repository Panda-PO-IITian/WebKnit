"""Deterministic single-explanation composer with traceability and quality safeguards.

Guarantees:
    * Produces ONE natural-English explanation per scan (2–5 sentences for valid
      scans; 1–2 for invalid input). Never creates separate basic/technical modes.
    * Every sentence maps to real ``evidence_id`` records in ``EvidenceLedger``
      via ``ExplanationTraceItem`` (zero invented or unbacked sentences).
    * Enforces quality guards against duplicate sentences, prohibited certainty
      language, raw-score probability mischaracterization, and false claims
      about unrun Block 8 live checks.
    * Preserves exact Block 7 golden wording whenever all live checks remain
      disabled (default offline scans).
"""

from __future__ import annotations

import re

from backend.app.services.explanation_engine.decision_policy import PolicyDecision
from backend.app.services.explanation_engine.evidence_interpreter import InterpretationSummary
from backend.app.services.explanation_engine.evidence_models import EvidenceLedger
from backend.app.services.explanation_engine.explanation_templates import (
    DraftSentence,
    build_authoritative_ti_sentence,
    build_dns_context_sentence,
    build_domain_wide_ti_conflict_sentence,
    build_html_external_cred_sentence,
    build_impersonation_or_lookalike_sentence,
    build_ip_literal_sentence,
    build_ml_concerning_sentence,
    build_ml_reassuring_sentence,
    build_official_caveat_sentence,
    build_official_domain_sentence,
    build_path_query_mention_sentence,
    build_rdap_context_sentence,
    build_redirect_concerning_sentence,
    build_redirect_cross_domain_sentence,
    build_shared_hosting_sentence,
    build_ti_status_context_sentence,
    build_tls_concerning_sentence,
    build_tls_valid_context_sentence,
    build_unavailable_component_sentence,
    build_unknown_domain_limitation_sentence,
)
from backend.app.services.explanation_engine.policy_registry import (
    ACTIVE_EXPLANATION_VERSION,
    HISTORICAL_POLICY_V1_VERSION,
)
from backend.app.services.explanation_engine.verdict_schemas import (
    ExplanationOutput,
    ExplanationTraceItem,
    FinalVerdictCode,
    RecommendedAction,
)

# Phrases strictly forbidden in user-facing explanations
_FORBIDDEN_PHRASES: tuple[str, ...] = (
    "completely safe",
    "guaranteed legitimate",
    "100% safe",
    "100% trusted",
    "virus-free",
    "fully verified",
    "probability of phishing",
    "probability that this website is phishing",
    "% chance",
    "random forest",
    "predict_proba",
    "uts #39",
    "etld+1",
)

_FORBIDDEN_WHEN_OFFLINE: tuple[str, ...] = (
    "valid tls certificate",
    "tls certificate is valid",
    "dns record confirmed",
    "newly registered domain",
    "appears on a threat-intelligence list",
)


def _normalize_sentence_text(text: str) -> str:
    cleaned = re.sub(r"\s+", " ", text.strip())
    if cleaned and cleaned[-1] not in ".!?":
        cleaned += "."
    return cleaned


def _deduplicate_drafts(drafts: list[DraftSentence]) -> list[DraftSentence]:
    """Drop duplicate or case-identical sentences while preserving order."""
    seen: set[str] = set()
    unique: list[DraftSentence] = []
    for draft in drafts:
        norm_text = _normalize_sentence_text(draft.text)
        key = norm_text.lower()
        if not norm_text or key in seen:
            continue
        seen.add(key)
        unique.append(
            DraftSentence(
                text=norm_text,
                evidence_ids=tuple(dict.fromkeys(draft.evidence_ids)),
                reason_codes=tuple(dict.fromkeys(draft.reason_codes)),
                supports_role=draft.supports_role,
                limitations=tuple(dict.fromkeys(draft.limitations)),
            )
        )
    return unique


def _validate_explanation_quality(
    *,
    full_text: str,
    traces: list[ExplanationTraceItem],
    ledger: EvidenceLedger,
    offline_only: bool,
) -> None:
    """Assert mandatory explanation honesty, traceability, and anti-jargon invariants."""
    lowered = full_text.lower()
    for phrase in _FORBIDDEN_PHRASES:
        if phrase in lowered:
            raise ValueError(f"Generated explanation violated prohibited phrase guard: {phrase!r}")

    if offline_only:
        for phrase in _FORBIDDEN_WHEN_OFFLINE:
            if phrase in lowered:
                raise ValueError(
                    f"Generated offline explanation falsely claimed live check result: {phrase!r}"
                )

    valid_ids = ledger.by_id()
    for trace in traces:
        if not trace.evidence_ids:
            raise ValueError(
                f"Explanation sentence {trace.sentence_index} lacks backing evidence_ids."
            )
        for ev_id in trace.evidence_ids:
            if ev_id not in valid_ids:
                raise ValueError(
                    f"Explanation sentence {trace.sentence_index} references unknown evidence_id {ev_id!r}."
                )


def _collect_closing_anchor_ids(
    ledger: EvidenceLedger,
    interp: InterpretationSummary,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Collect the primary evidence IDs supporting the closing synthesis/action sentence."""
    ids: list[str] = []
    codes: list[str] = []
    candidates = [
        interp.invalid_input_item,
        *interp.authoritative_threat_intel_items[:1],
        *interp.domain_wide_threat_intel_items[:1],
        interp.tls_concerning_item,
        interp.redirect_concerning_item,
        interp.html_external_cred_form_item,
        *interp.impersonation_items[:1],
        *interp.lookalike_items[:1],
        *interp.mixed_script_items[:1],
        interp.official_domain_item,
        interp.ml_item,
        interp.domain_unavailable_item,
        interp.unknown_domain_item,
        interp.shared_hosting_tenant_item,
        *interp.path_query_mention_items[:1],
        interp.ip_literal_item,
    ]
    for item in candidates:
        if item is not None and item.evidence_id not in ids:
            ids.append(item.evidence_id)
            if item.reason_code not in codes:
                codes.append(item.reason_code)
    if not ids and ledger.items:
        ids.append(ledger.items[0].evidence_id)
        codes.append(ledger.items[0].reason_code)
    return (tuple(ids), tuple(codes))


def _collect_live_context_sentences(
    interp: InterpretationSummary,
    *,
    max_sentences: int = 2,
    skip_technical_concerns: bool = False,
) -> list[DraftSentence]:
    """Select up to ``max_sentences`` highest-value live evidence sentences for natural synthesis."""
    selected: list[DraftSentence] = []

    def _add(draft: DraftSentence | None) -> bool:
        if draft is None or len(selected) >= max_sentences:
            return False
        selected.append(draft)
        return True

    if not skip_technical_concerns:
        if interp.tls_concerning_item is not None:
            _add(build_tls_concerning_sentence(interp.tls_concerning_item))
        if interp.redirect_concerning_item is not None:
            _add(build_redirect_concerning_sentence(interp.redirect_concerning_item))
        if interp.html_external_cred_form_item is not None:
            _add(build_html_external_cred_sentence(interp.html_external_cred_form_item))

    if interp.redirect_cross_domain_item is not None:
        _add(build_redirect_cross_domain_sentence(interp.redirect_cross_domain_item))

    if interp.rdap_item is not None:
        _add(build_rdap_context_sentence(interp.rdap_item))

    if interp.dns_item is not None:
        _add(build_dns_context_sentence(interp.dns_item))

    if interp.tls_valid_item is not None:
        _add(build_tls_valid_context_sentence(interp.tls_valid_item))

    if interp.stale_threat_intel_items:
        _add(build_ti_status_context_sentence(interp.stale_threat_intel_items[0]))
    elif interp.ti_consent_or_privacy_items:
        _add(build_ti_status_context_sentence(interp.ti_consent_or_privacy_items[0]))
    elif interp.no_match_threat_intel_items:
        _add(build_ti_status_context_sentence(interp.no_match_threat_intel_items[0]))

    return selected[:max_sentences]


def _has_any_live_evidence(interp: InterpretationSummary) -> bool:
    """Return True if any Block 8 live check produced evidence (executed, blocked, skipped, or failed)."""
    return bool(
        interp.live_checks_executed_count > 0
        or interp.authoritative_threat_intel_items
        or interp.domain_wide_threat_intel_items
        or interp.stale_threat_intel_items
        or interp.no_match_threat_intel_items
        or interp.ti_consent_or_privacy_items
        or interp.dns_item is not None
        or interp.rdap_item is not None
        or interp.tls_valid_item is not None
        or interp.tls_concerning_item is not None
        or interp.redirect_concerning_item is not None
        or interp.redirect_cross_domain_item is not None
        or interp.html_inspected_item is not None
    )


def generate_explanation(
    *,
    ledger: EvidenceLedger,
    interp: InterpretationSummary,
    decision: PolicyDecision,
    recommendation: RecommendedAction,
) -> tuple[ExplanationOutput, list[ExplanationTraceItem]]:
    """Compose one deterministic, natural-English explanation and its internal evidence trace."""
    has_live = _has_any_live_evidence(interp)
    offline_only = not has_live
    drafts: list[DraftSentence] = []
    rule = decision.applied_rule_id

    # 1. Invalid input
    if decision.verdict == FinalVerdictCode.INVALID_INPUT and interp.invalid_input_item is not None:
        item = interp.invalid_input_item
        drafts.append(
            DraftSentence(
                text=(
                    "WebKnit could not check this entry because it is not a valid or supported "
                    "HTTP or HTTPS web address."
                ),
                evidence_ids=(item.evidence_id,),
                reason_codes=(item.reason_code,),
                supports_role="unavailable",
                limitations=tuple(item.limitations),
            )
        )
        drafts.append(
            DraftSentence(
                text=recommendation.text,
                evidence_ids=(item.evidence_id,),
                reason_codes=(item.reason_code,),
                supports_role="action",
            )
        )

    # 2. Block 8 authoritative exact-URL threat intelligence (v2 or v1 hook)
    elif rule in {
        "RULE_V2_AUTHORITATIVE_EXACT_URL_THREAT_MATCH",
        "RULE_FUTURE_AUTHORITATIVE_THREAT_INTEL",
    } and interp.authoritative_threat_intel_items:
        ti_item = interp.authoritative_threat_intel_items[0]
        drafts.append(
            build_authoritative_ti_sentence(
                ti_item,
                on_official_domain=interp.has_official_domain,
                official_brand_name=interp.official_brand_name,
                on_shared_hosting=interp.shared_hosting_tenant_item is not None,
            )
        )
        if interp.primary_impersonation_or_lookalike is not None:
            drafts.append(
                build_impersonation_or_lookalike_sentence(interp.primary_impersonation_or_lookalike)
            )
        elif interp.ml_predicted_phishing and interp.ml_item is not None:
            drafts.append(build_ml_concerning_sentence(interp.ml_item, corroborated_by_domain=True))
        elif interp.ml_predicted_legitimate and interp.ml_item is not None and not interp.has_official_domain:
            drafts.append(
                DraftSentence(
                    text=(
                        "Even though WebKnit's URL-pattern check did not flag the address on its "
                        "own, an active verified listing for this exact link takes precedence."
                    ),
                    evidence_ids=(interp.ml_item.evidence_id, ti_item.evidence_id),
                    reason_codes=(interp.ml_item.reason_code, ti_item.reason_code),
                    supports_role="conflict",
                    limitations=tuple(interp.ml_item.limitations),
                )
            )
        drafts.extend(_collect_live_context_sentences(interp, max_sentences=1))
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=recommendation.text,
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 2b. Broad domain-wide threat listing conflicting with verified official domain
    elif rule == "RULE_V2_DOMAIN_WIDE_THREAT_CONFLICTS_OFFICIAL" and interp.domain_wide_threat_intel_items:
        drafts.append(
            build_domain_wide_ti_conflict_sentence(
                interp.domain_wide_threat_intel_items[0],
                interp.official_domain_item,
            )
        )
        if interp.ml_predicted_phishing and interp.ml_item is not None:
            drafts.append(build_ml_concerning_sentence(interp.ml_item))
        elif interp.ml_predicted_legitimate and interp.ml_item is not None:
            drafts.append(build_ml_reassuring_sentence(interp.ml_item))
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=recommendation.text,
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 3. Rule I — Both ML and Domain Intelligence unavailable
    elif rule == "RULE_I_BOTH_SERVICES_UNAVAILABLE":
        drafts.append(
            build_unavailable_component_sentence(
                ml_item=interp.ml_item,
                dom_item=interp.domain_unavailable_item,
                both_unavailable=True,
            )
        )
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=(
                    "Without those checks, there is not enough information to assess whether "
                    "this address is trustworthy."
                ),
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="limitation",
            )
        )
        drafts.append(
            DraftSentence(
                text=recommendation.text,
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 4. Rule G1 — Model unavailable, strong domain impersonation/lookalike warning present
    elif rule == "RULE_G1_MODEL_UNAVAILABLE_STRONG_DOMAIN_WARNING":
        primary = interp.primary_impersonation_or_lookalike
        if primary is not None:
            drafts.append(build_impersonation_or_lookalike_sentence(primary))
        drafts.append(
            build_unavailable_component_sentence(
                ml_item=interp.ml_item,
                dom_item=None,
                both_unavailable=False,
            )
        )
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=(
                    "Even without the URL-pattern check, this domain warning makes the address "
                    f"concerning. {recommendation.text}"
                ),
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 5. Rule G2 — Model unavailable, no strong domain warning
    elif rule == "RULE_G2_MODEL_UNAVAILABLE_NO_STRONG_WARNING":
        drafts.append(
            build_unavailable_component_sentence(
                ml_item=interp.ml_item,
                dom_item=None,
                both_unavailable=False,
            )
        )
        if interp.official_domain_item is not None:
            drafts.append(build_official_domain_sentence(interp.official_domain_item))
        elif interp.unknown_domain_item is not None:
            offline_tail = ", and live website checks were not run." if offline_only else "."
            drafts.append(
                DraftSentence(
                    text=(
                        "Domain checks did not find a verified brand match or strong impersonation "
                        f"warning{offline_tail}"
                    ),
                    evidence_ids=(interp.unknown_domain_item.evidence_id,),
                    reason_codes=(interp.unknown_domain_item.reason_code,),
                    supports_role="limitation",
                    limitations=tuple(interp.unknown_domain_item.limitations),
                )
            )
        elif interp.shared_hosting_tenant_item is not None:
            drafts.append(build_shared_hosting_sentence(interp.shared_hosting_tenant_item))
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=(
                    "Because a core check was unavailable, there is not enough information to "
                    f"decide whether this address is trustworthy. {recommendation.text}"
                ),
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 6. Rule H1 — Domain unavailable, ML flagged phishing
    elif rule == "RULE_H1_DOMAIN_UNAVAILABLE_ML_PHISHING":
        if interp.ml_item is not None:
            drafts.append(build_ml_concerning_sentence(interp.ml_item))
        drafts.append(
            build_unavailable_component_sentence(
                ml_item=None,
                dom_item=interp.domain_unavailable_item,
                both_unavailable=False,
            )
        )
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=recommendation.text,
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 7. Rule H2 — Domain unavailable, ML predicted legitimate
    elif rule == "RULE_H2_DOMAIN_UNAVAILABLE_ML_LEGITIMATE":
        if interp.ml_item is not None:
            drafts.append(build_ml_reassuring_sentence(interp.ml_item))
        drafts.append(
            build_unavailable_component_sentence(
                ml_item=None,
                dom_item=interp.domain_unavailable_item,
                both_unavailable=False,
            )
        )
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=(
                    "Because domain checks could not confirm ownership or rule out brand "
                    "imitation, there is not enough information for a reassuring verdict. "
                    f"{recommendation.text}"
                ),
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 8. Rule A — Conflicting ML phishing flag + Verified official domain match
    elif rule == "RULE_A_CONFLICTING_ML_AND_OFFICIAL_DOMAIN":
        if interp.authoritative_threat_intel_items:
            drafts.append(build_authoritative_ti_sentence(interp.authoritative_threat_intel_items[0]))
        elif interp.ml_item is not None:
            drafts.append(
                build_ml_concerning_sentence(
                    interp.ml_item,
                    auth_wording_item=interp.observed_auth_wording_item,
                    with_official_conflict=True,
                )
            )
        if interp.official_domain_item is not None:
            drafts.append(
                build_official_domain_sentence(interp.official_domain_item, contrasts_with_ml=True)
            )
        if has_live:
            drafts.extend(_collect_live_context_sentences(interp, max_sentences=1))
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        offline_clause = " and live website checks were not run" if offline_only else ""
        drafts.append(
            DraftSentence(
                text=(
                    f"Because the URL-pattern check raised a concern while the domain check was "
                    f"reassuring{offline_clause}, {recommendation.text[0].lower()}{recommendation.text[1:]}"
                ),
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="conflict",
            )
        )

    # 9. Rule B — Corroborated ML phishing flag + Domain impersonation or lookalike
    elif rule == "RULE_B_CORROBORATED_IMPERSONATION_OR_LOOKALIKE":
        primary = interp.primary_impersonation_or_lookalike
        if primary is not None:
            drafts.append(build_impersonation_or_lookalike_sentence(primary))
        if interp.ml_item is not None:
            drafts.append(
                build_ml_concerning_sentence(interp.ml_item, corroborated_by_domain=True)
            )
        if interp.shared_hosting_tenant_item is not None:
            drafts.append(build_shared_hosting_sentence(interp.shared_hosting_tenant_item))
        if has_live:
            drafts.extend(_collect_live_context_sentences(interp, max_sentences=1))
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=recommendation.text,
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 10. Rule C1 — Strong hostname impersonation despite legitimate ML prediction
    elif rule == "RULE_C1_STRONG_IMPERSONATION_DESPITE_LEGIT_ML":
        if interp.impersonation_items:
            drafts.append(build_impersonation_or_lookalike_sentence(interp.impersonation_items[0]))
        if interp.ml_item is not None:
            drafts.append(
                build_ml_reassuring_sentence(interp.ml_item, contrasts_with_domain_warning=True)
            )
        if has_live:
            drafts.extend(_collect_live_context_sentences(interp, max_sentences=1))
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=recommendation.text,
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 11. Rule C2 — Fuzzy lookalike or mixed-script label with legitimate ML prediction
    elif rule == "RULE_C2_LOOKALIKE_OR_MIXED_SCRIPT_WITH_LEGIT_ML":
        warning_item = (
            interp.lookalike_items[0]
            if interp.lookalike_items
            else (interp.mixed_script_items[0] if interp.mixed_script_items else None)
        )
        if warning_item is not None:
            drafts.append(build_impersonation_or_lookalike_sentence(warning_item))
        if interp.ml_item is not None:
            drafts.append(
                build_ml_reassuring_sentence(interp.ml_item, contrasts_with_domain_warning=True)
            )
        if has_live:
            drafts.extend(_collect_live_context_sentences(interp, max_sentences=1))
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=recommendation.text,
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 12. Rule D — ML phishing prediction without independent domain impersonation corroboration
    elif rule == "RULE_D_ML_PHISHING_WITHOUT_DOMAIN_CORROBORATION":
        if interp.ml_item is not None:
            drafts.append(build_ml_concerning_sentence(interp.ml_item))
        if interp.ip_literal_item is not None:
            drafts.append(build_ip_literal_sentence(interp.ip_literal_item))
        elif interp.path_query_mention_items:
            drafts.append(build_path_query_mention_sentence(interp.path_query_mention_items[0]))
        elif interp.shared_hosting_tenant_item is not None:
            drafts.append(build_shared_hosting_sentence(interp.shared_hosting_tenant_item))
        elif interp.unknown_domain_item is not None and offline_only:
            drafts.append(
                DraftSentence(
                    text=(
                        "Domain checks did not find a verified brand match or clear brand "
                        "imitation, and live website checks were not run."
                    ),
                    evidence_ids=(interp.unknown_domain_item.evidence_id,),
                    reason_codes=(interp.unknown_domain_item.reason_code,),
                    supports_role="limitation",
                    limitations=tuple(interp.unknown_domain_item.limitations),
                )
            )
        if has_live:
            live_sentences = _collect_live_context_sentences(interp, max_sentences=2)
            drafts.extend(live_sentences)
            if not live_sentences and interp.unknown_domain_item is not None:
                drafts.append(
                    build_unknown_domain_limitation_sentence(
                        interp.unknown_domain_item,
                        offline_only=False,
                    )
                )
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=recommendation.text,
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 12b. Rule V2 Official domain + live technical warning (TLS/Redirect/HTML)
    elif rule == "RULE_V2_OFFICIAL_DOMAIN_WITH_LIVE_CONCERN":
        if interp.tls_concerning_item is not None:
            drafts.append(build_tls_concerning_sentence(interp.tls_concerning_item))
        if interp.redirect_concerning_item is not None:
            drafts.append(build_redirect_concerning_sentence(interp.redirect_concerning_item))
        if interp.html_external_cred_form_item is not None:
            drafts.append(build_html_external_cred_sentence(interp.html_external_cred_form_item))
        if interp.official_domain_item is not None:
            drafts.append(
                build_official_domain_sentence(interp.official_domain_item, contrasts_with_ml=True)
            )
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=recommendation.text,
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 12c. Rule V2 Unverified domain + live technical warning (TLS/Redirect/HTML/domain-wide TI)
    elif rule == "RULE_V2_LIVE_TECHNICAL_SECURITY_CONCERN":
        if interp.domain_wide_threat_intel_items:
            drafts.append(
                build_domain_wide_ti_conflict_sentence(interp.domain_wide_threat_intel_items[0])
            )
        if interp.tls_concerning_item is not None:
            drafts.append(build_tls_concerning_sentence(interp.tls_concerning_item))
        if interp.redirect_concerning_item is not None:
            drafts.append(build_redirect_concerning_sentence(interp.redirect_concerning_item))
        if interp.html_external_cred_form_item is not None:
            drafts.append(build_html_external_cred_sentence(interp.html_external_cred_form_item))
        if interp.ml_item is not None:
            drafts.append(
                DraftSentence(
                    text=(
                        "Although WebKnit's offline URL-pattern check did not flag this address on "
                        "its own, these live technical warning signs warrant caution."
                    ),
                    evidence_ids=(interp.ml_item.evidence_id,),
                    reason_codes=(interp.ml_item.reason_code,),
                    supports_role="conflict",
                    limitations=tuple(interp.ml_item.limitations),
                )
            )
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=recommendation.text,
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 13. Rule E — Legitimate ML + Verified official domain match
    elif rule == "RULE_E_LEGIT_ML_AND_OFFICIAL_DOMAIN":
        if interp.official_domain_item is not None:
            drafts.append(
                build_official_domain_sentence(
                    interp.official_domain_item,
                    paired_with_reassuring_ml=interp.ml_item,
                )
            )
            if has_live:
                drafts.extend(_collect_live_context_sentences(interp, max_sentences=1))
            drafts.append(
                build_official_caveat_sentence(
                    interp.official_domain_item,
                    offline_only=offline_only,
                )
            )
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=recommendation.text,
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    # 14. Rule F — Legitimate ML + no strong domain or live warning
    else:
        if interp.ml_item is not None:
            drafts.append(build_ml_reassuring_sentence(interp.ml_item))
        if interp.path_query_mention_items:
            drafts.append(build_path_query_mention_sentence(interp.path_query_mention_items[0]))
        if interp.shared_hosting_tenant_item is not None:
            drafts.append(build_shared_hosting_sentence(interp.shared_hosting_tenant_item))
        elif interp.unknown_domain_item is not None:
            drafts.append(
                build_unknown_domain_limitation_sentence(
                    interp.unknown_domain_item,
                    offline_only=offline_only,
                )
            )
        if has_live:
            drafts.extend(_collect_live_context_sentences(interp, max_sentences=1))
        anchor_ids, anchor_codes = _collect_closing_anchor_ids(ledger, interp)
        drafts.append(
            DraftSentence(
                text=recommendation.text,
                evidence_ids=anchor_ids,
                reason_codes=anchor_codes,
                supports_role="action",
            )
        )

    clean_drafts = _deduplicate_drafts(drafts)

    # Cap to at most 5 concise sentences (preserving first evidence + final action sentence)
    if len(clean_drafts) > 5:
        clean_drafts = clean_drafts[:4] + [clean_drafts[-1]]

    traces: list[ExplanationTraceItem] = []
    all_refs: list[str] = []
    for idx, draft in enumerate(clean_drafts):
        traces.append(
            ExplanationTraceItem(
                sentence_index=idx,
                sentence=draft.text,
                evidence_ids=list(draft.evidence_ids),
                reason_codes=list(draft.reason_codes),
                supports_role=draft.supports_role,
                limitations=list(draft.limitations),
            )
        )
        for ev_id in draft.evidence_ids:
            if ev_id not in all_refs:
                all_refs.append(ev_id)

    full_text = " ".join(t.sentence for t in traces)
    _validate_explanation_quality(
        full_text=full_text,
        traces=traces,
        ledger=ledger,
        offline_only=offline_only,
    )

    gen_ver = (
        "explanation_v1"
        if decision.policy_version == HISTORICAL_POLICY_V1_VERSION
        else ACTIVE_EXPLANATION_VERSION
    )
    output = ExplanationOutput(
        text=full_text,
        language="en",
        generator_version=gen_ver,
        evidence_references=all_refs,
    )
    return (output, traces)
