"""Deterministic, versioned risk decision policy engine (``risk_policy_v1`` & ``risk_policy_v2``).

Core principles:
    * Zero arbitrary numerical weights or heuristic percentages.
    * Historical ``risk_policy_v1`` (Block 7 offline-only) is preserved intact for
      auditing and regression comparisons.
    * Active ``risk_policy_v2`` (Block 8) preserves every offline rule verbatim when
      no live security checks run, while cleanly integrating opt-in live evidence:
      - Unlocks ``likely_malicious`` ONLY for fresh, verified, authoritative exact-URL
        external threat intelligence (PhishTank phishing, URLhaus malware distribution,
        Google Web Risk), clearly distinguishing page-level threat from domain ownership.
      - Conservatively treats broad domain-wide threat listings conflicting with a
        verified official domain as ``mixed_signals`` (and on shared hosting as
        ``suspicious``) so unrelated pages are never condemned blindly.
      - Surfaces verified live technical concerns (TLS certificate failures, HTTPS->HTTP
        downgrade, blocked private redirect targets, cross-domain credential forms) as
        ``suspicious`` (or ``mixed_signals`` on verified official domains).
      - Strictly prevents valid TLS, DNS records/NXDOMAIN, domain age alone, cross-domain
        redirects alone, neutral login forms, or threat-intel no-match/stale/unavailable
        states from over-escalating or proving safety.
"""

from __future__ import annotations

from dataclasses import dataclass

from backend.app.services.explanation_engine.evidence_interpreter import InterpretationSummary
from backend.app.services.explanation_engine.evidence_models import EvidenceLedger
from backend.app.services.explanation_engine.policy_registry import (
    ACTIVE_POLICY_VERSION,
    HISTORICAL_POLICY_V1_VERSION,
)
from backend.app.services.explanation_engine.verdict_schemas import (
    VERDICT_DISPLAY_LABELS,
    FinalAssessment,
    FinalVerdictCode,
)


@dataclass(frozen=True)
class PolicyDecision:
    """Deterministic output of one risk-policy evaluation."""

    verdict: FinalVerdictCode
    verdict_label: str
    policy_version: str
    applied_rule_id: str
    rule_rationale: str
    has_conflicting_signals: bool

    def to_final_assessment(self) -> FinalAssessment:
        return FinalAssessment(
            verdict=self.verdict,
            verdict_label=self.verdict_label,
            policy_version=self.policy_version,
            applied_rule_id=self.applied_rule_id,
            has_conflicting_signals=self.has_conflicting_signals,
        )


def _make_decision(
    verdict: FinalVerdictCode,
    rule_id: str,
    rationale: str,
    *,
    has_conflict: bool,
    policy_version: str = ACTIVE_POLICY_VERSION,
) -> PolicyDecision:
    return PolicyDecision(
        verdict=verdict,
        verdict_label=VERDICT_DISPLAY_LABELS[verdict],
        policy_version=policy_version,
        applied_rule_id=rule_id,
        rule_rationale=rationale,
        has_conflicting_signals=has_conflict,
    )


def evaluate_decision_policy_v1(
    ledger: EvidenceLedger,
    interp: InterpretationSummary,
) -> PolicyDecision:
    """Preserved historical Block 7 ``risk_policy_v1`` deterministic evaluation."""
    _ = ledger
    pv = HISTORICAL_POLICY_V1_VERSION

    if interp.is_invalid_input:
        return _make_decision(
            FinalVerdictCode.INVALID_INPUT,
            "RULE_INVALID_INPUT",
            "Submitted address failed URL or hostname validation.",
            has_conflict=False,
            policy_version=pv,
        )

    if interp.authoritative_threat_intel_items:
        if interp.has_official_domain:
            return _make_decision(
                FinalVerdictCode.MIXED_SIGNALS,
                "RULE_A_CONFLICTING_ML_AND_OFFICIAL_DOMAIN",
                "Authoritative threat intelligence flagged a URL hosted on a verified official domain.",
                has_conflict=True,
                policy_version=pv,
            )
        return _make_decision(
            FinalVerdictCode.LIKELY_MALICIOUS,
            "RULE_FUTURE_AUTHORITATIVE_THREAT_INTEL",
            "Authoritative, fresh external threat-intelligence source confirmed an active malicious listing.",
            has_conflict=interp.has_conflicting_signals,
            policy_version=pv,
        )

    if not interp.ml_available and not interp.domain_available:
        return _make_decision(
            FinalVerdictCode.INSUFFICIENT_INFORMATION,
            "RULE_I_BOTH_SERVICES_UNAVAILABLE",
            "Both the ML URL-pattern classifier and domain-intelligence service were unavailable or errored.",
            has_conflict=False,
            policy_version=pv,
        )

    if not interp.ml_available and interp.domain_available:
        if interp.has_strong_domain_warning:
            return _make_decision(
                FinalVerdictCode.SUSPICIOUS,
                "RULE_G1_MODEL_UNAVAILABLE_STRONG_DOMAIN_WARNING",
                "ML model was unavailable, but domain intelligence detected brand impersonation or lookalike evidence.",
                has_conflict=False,
                policy_version=pv,
            )
        return _make_decision(
            FinalVerdictCode.INSUFFICIENT_INFORMATION,
            "RULE_G2_MODEL_UNAVAILABLE_NO_STRONG_WARNING",
            "ML model was unavailable and domain intelligence found no strong warning; remaining checks are insufficient for a reassuring verdict.",
            has_conflict=False,
            policy_version=pv,
        )

    if interp.ml_available and not interp.domain_available:
        if interp.ml_predicted_phishing:
            return _make_decision(
                FinalVerdictCode.SUSPICIOUS,
                "RULE_H1_DOMAIN_UNAVAILABLE_ML_PHISHING",
                "Domain intelligence was unavailable while the ML URL-pattern classifier flagged phishing patterns.",
                has_conflict=False,
                policy_version=pv,
            )
        return _make_decision(
            FinalVerdictCode.INSUFFICIENT_INFORMATION,
            "RULE_H2_DOMAIN_UNAVAILABLE_ML_LEGITIMATE",
            "Domain intelligence was unavailable while the ML classifier predicted legitimate; missing domain checks prevent a reassuring verdict.",
            has_conflict=False,
            policy_version=pv,
        )

    if interp.ml_predicted_phishing and interp.has_official_domain:
        return _make_decision(
            FinalVerdictCode.MIXED_SIGNALS,
            "RULE_A_CONFLICTING_ML_AND_OFFICIAL_DOMAIN",
            "ML classifier flagged URL patterns while domain intelligence independently matched a verified official organisation domain.",
            has_conflict=True,
            policy_version=pv,
        )

    if interp.ml_predicted_phishing and interp.has_strong_domain_warning:
        return _make_decision(
            FinalVerdictCode.SUSPICIOUS,
            "RULE_B_CORROBORATED_IMPERSONATION_OR_LOOKALIKE",
            "Both ML URL-pattern analysis and domain impersonation/lookalike checks raised concerning signals (conservatively capped at suspicious under risk_policy_v1).",
            has_conflict=False,
            policy_version=pv,
        )

    if interp.ml_predicted_legitimate and interp.has_impersonation:
        return _make_decision(
            FinalVerdictCode.SUSPICIOUS,
            "RULE_C1_STRONG_IMPERSONATION_DESPITE_LEGIT_ML",
            "Domain intelligence detected strong brand-impersonation evidence on the hostname; a non-phishing ML prediction does not erase this warning.",
            has_conflict=True,
            policy_version=pv,
        )

    if interp.ml_predicted_legitimate and (interp.has_lookalike or interp.has_mixed_script_only):
        return _make_decision(
            FinalVerdictCode.MIXED_SIGNALS,
            "RULE_C2_LOOKALIKE_OR_MIXED_SCRIPT_WITH_LEGIT_ML",
            "Domain intelligence flagged a possible lookalike spelling or mixed-script hostname while the ML classifier did not flag phishing.",
            has_conflict=True,
            policy_version=pv,
        )

    if interp.ml_predicted_phishing:
        return _make_decision(
            FinalVerdictCode.SUSPICIOUS,
            "RULE_D_ML_PHISHING_WITHOUT_DOMAIN_CORROBORATION",
            "ML classifier flagged phishing-like URL patterns without independent domain impersonation corroboration.",
            has_conflict=False,
            policy_version=pv,
        )

    if interp.ml_predicted_legitimate and interp.has_official_domain:
        return _make_decision(
            FinalVerdictCode.NO_STRONG_INDICATORS,
            "RULE_E_LEGIT_ML_AND_OFFICIAL_DOMAIN",
            "ML classifier predicted legitimate and domain intelligence matched a verified official domain with no conflicting warnings (page-safety caveat retained).",
            has_conflict=False,
            policy_version=pv,
        )

    return _make_decision(
        FinalVerdictCode.NO_STRONG_INDICATORS,
        "RULE_F_LEGIT_ML_AND_NO_STRONG_DOMAIN_WARNING",
        "Both available checks completed without strong threat indicators (path/query brand mentions and shared hosting alone do not increase risk).",
        has_conflict=False,
        policy_version=pv,
    )


def evaluate_decision_policy_v2(
    ledger: EvidenceLedger,
    interp: InterpretationSummary,
) -> PolicyDecision:
    """Apply active Block 8 ``risk_policy_v2`` rules deterministically."""
    _ = ledger
    pv = ACTIVE_POLICY_VERSION

    # Priority 1: Invalid or unsupported web address
    if interp.is_invalid_input:
        return _make_decision(
            FinalVerdictCode.INVALID_INPUT,
            "RULE_INVALID_INPUT",
            "Submitted address failed URL or hostname validation.",
            has_conflict=False,
            policy_version=pv,
        )

    # Priority 2: Fresh, verified, authoritative EXACT-URL external threat-intelligence match
    # Unlocks likely_malicious even on verified official domains or shared-hosting platforms
    # because exact-URL evidence targets the specific hosted page rather than domain ownership.
    if interp.authoritative_threat_intel_items:
        conflict_flag = interp.has_official_domain or interp.has_conflicting_signals
        if interp.has_official_domain:
            rationale = (
                "An authoritative, fresh external threat-intelligence listing flagged this exact "
                "URL even though the main domain matches a verified organisation (indicating a "
                "possible compromised page or abusive user-hosted content)."
            )
        elif interp.shared_hosting_tenant_item is not None:
            rationale = (
                "An authoritative, fresh external threat-intelligence listing flagged this exact "
                "user-hosted page on a shared hosting platform."
            )
        else:
            rationale = (
                "An authoritative, fresh external threat-intelligence source confirmed an active "
                "malicious listing for this exact URL."
            )
        return _make_decision(
            FinalVerdictCode.LIKELY_MALICIOUS,
            "RULE_V2_AUTHORITATIVE_EXACT_URL_THREAT_MATCH",
            rationale,
            has_conflict=conflict_flag,
            policy_version=pv,
        )

    # Priority 3: Broad registrable-domain threat listing (NOT exact-URL)
    # Never blindly condemns every unrelated page on verified official or shared-hosting domains.
    if interp.domain_wide_threat_intel_items:
        if interp.has_official_domain:
            return _make_decision(
                FinalVerdictCode.MIXED_SIGNALS,
                "RULE_V2_DOMAIN_WIDE_THREAT_CONFLICTS_OFFICIAL",
                "A broad domain-wide threat listing conflicts with verified official domain ownership; conservatively returning mixed_signals instead of condemning every hosted page.",
                has_conflict=True,
                policy_version=pv,
            )
        return _make_decision(
            FinalVerdictCode.SUSPICIOUS,
            "RULE_V2_LIVE_TECHNICAL_SECURITY_CONCERN",
            "A broad domain-wide threat listing applies to the registrable domain without an exact-URL confirmation; conservatively classified as suspicious.",
            has_conflict=interp.ml_predicted_legitimate,
            policy_version=pv,
        )

    # Priority 4: Rule I — Both offline core services unavailable or errored
    if not interp.ml_available and not interp.domain_available:
        return _make_decision(
            FinalVerdictCode.INSUFFICIENT_INFORMATION,
            "RULE_I_BOTH_SERVICES_UNAVAILABLE",
            "Both the ML URL-pattern classifier and domain-intelligence service were unavailable or errored.",
            has_conflict=False,
            policy_version=pv,
        )

    # Priority 5–6: Rule G — ML model unavailable/errored, domain intelligence succeeded
    if not interp.ml_available and interp.domain_available:
        if interp.has_strong_domain_warning:
            return _make_decision(
                FinalVerdictCode.SUSPICIOUS,
                "RULE_G1_MODEL_UNAVAILABLE_STRONG_DOMAIN_WARNING",
                "ML model was unavailable, but domain intelligence detected brand impersonation or lookalike evidence.",
                has_conflict=False,
                policy_version=pv,
            )
        return _make_decision(
            FinalVerdictCode.INSUFFICIENT_INFORMATION,
            "RULE_G2_MODEL_UNAVAILABLE_NO_STRONG_WARNING",
            "ML model was unavailable and domain intelligence found no strong warning; remaining checks are insufficient for a reassuring verdict.",
            has_conflict=False,
            policy_version=pv,
        )

    # Priority 7–8: Rule H — Domain intelligence unavailable/errored, ML model succeeded
    if interp.ml_available and not interp.domain_available:
        if interp.ml_predicted_phishing:
            return _make_decision(
                FinalVerdictCode.SUSPICIOUS,
                "RULE_H1_DOMAIN_UNAVAILABLE_ML_PHISHING",
                "Domain intelligence was unavailable while the ML URL-pattern classifier flagged phishing patterns.",
                has_conflict=False,
                policy_version=pv,
            )
        return _make_decision(
            FinalVerdictCode.INSUFFICIENT_INFORMATION,
            "RULE_H2_DOMAIN_UNAVAILABLE_ML_LEGITIMATE",
            "Domain intelligence was unavailable while the ML classifier predicted legitimate; missing domain checks prevent a reassuring verdict.",
            has_conflict=False,
            policy_version=pv,
        )

    # Both offline ML classifier and Domain Intelligence succeeded cleanly below this line.

    # Priority 9: Rule A — Conflicting ML phishing flag + Verified official domain match
    if interp.ml_predicted_phishing and interp.has_official_domain:
        return _make_decision(
            FinalVerdictCode.MIXED_SIGNALS,
            "RULE_A_CONFLICTING_ML_AND_OFFICIAL_DOMAIN",
            "ML classifier flagged URL patterns while domain intelligence independently matched a verified official organisation domain.",
            has_conflict=True,
            policy_version=pv,
        )

    # Priority 10: Rule B — Corroborated ML phishing flag + Domain impersonation or lookalike
    if interp.ml_predicted_phishing and interp.has_strong_domain_warning:
        return _make_decision(
            FinalVerdictCode.SUSPICIOUS,
            "RULE_B_CORROBORATED_IMPERSONATION_OR_LOOKALIKE",
            "Both ML URL-pattern analysis and domain impersonation/lookalike checks raised concerning signals (conservatively capped at suspicious without fresh authoritative threat intelligence).",
            has_conflict=False,
            policy_version=pv,
        )

    # Priority 11: Rule C1 — Strong hostname brand impersonation despite legitimate ML prediction
    if interp.ml_predicted_legitimate and interp.has_impersonation:
        return _make_decision(
            FinalVerdictCode.SUSPICIOUS,
            "RULE_C1_STRONG_IMPERSONATION_DESPITE_LEGIT_ML",
            "Domain intelligence detected strong brand-impersonation evidence on the hostname; a non-phishing ML prediction does not erase this warning.",
            has_conflict=True,
            policy_version=pv,
        )

    # Priority 12: Rule C2 — Fuzzy spelling lookalike or mixed-script label with legitimate ML prediction
    if interp.ml_predicted_legitimate and (interp.has_lookalike or interp.has_mixed_script_only):
        return _make_decision(
            FinalVerdictCode.MIXED_SIGNALS,
            "RULE_C2_LOOKALIKE_OR_MIXED_SCRIPT_WITH_LEGIT_ML",
            "Domain intelligence flagged a possible lookalike spelling or mixed-script hostname while the ML classifier did not flag phishing.",
            has_conflict=True,
            policy_version=pv,
        )

    # Priority 13: Rule D — ML phishing prediction without independent domain corroboration
    if interp.ml_predicted_phishing:
        return _make_decision(
            FinalVerdictCode.SUSPICIOUS,
            "RULE_D_ML_PHISHING_WITHOUT_DOMAIN_CORROBORATION",
            "ML classifier flagged phishing-like URL patterns without independent domain impersonation corroboration.",
            has_conflict=False,
            policy_version=pv,
        )

    # Priority 14: Block 8 live technical security concern on a verified official domain
    # (TLS validation failure, HTTPS->HTTP downgrade, blocked restricted redirect, external cred form)
    if interp.ml_predicted_legitimate and interp.has_official_domain and interp.has_live_technical_concern:
        return _make_decision(
            FinalVerdictCode.MIXED_SIGNALS,
            "RULE_V2_OFFICIAL_DOMAIN_WITH_LIVE_CONCERN",
            "Main domain matches a verified official organisation and ML predicted legitimate, but live security checks detected a technical warning.",
            has_conflict=True,
            policy_version=pv,
        )

    # Priority 15: Block 8 live technical security concern on an unverified domain
    if interp.ml_predicted_legitimate and interp.has_live_technical_concern:
        return _make_decision(
            FinalVerdictCode.SUSPICIOUS,
            "RULE_V2_LIVE_TECHNICAL_SECURITY_CONCERN",
            "Live security checks detected a TLS validation failure, unsafe redirect behaviour, or an external credential-posting form despite a non-phishing URL-pattern score.",
            has_conflict=True,
            policy_version=pv,
        )

    # Priority 16: Rule E — Legitimate ML prediction + Verified official domain match
    if interp.ml_predicted_legitimate and interp.has_official_domain:
        return _make_decision(
            FinalVerdictCode.NO_STRONG_INDICATORS,
            "RULE_E_LEGIT_ML_AND_OFFICIAL_DOMAIN",
            "ML classifier predicted legitimate and domain intelligence matched a verified official domain with no conflicting warnings (page-safety caveat retained).",
            has_conflict=False,
            policy_version=pv,
        )

    # Priority 17: Rule F — Legitimate ML + no strong domain or live technical warnings
    # Valid TLS, DNS/NXDOMAIN, RDAP age alone, cross-domain redirects alone, neutral login forms,
    # and threat-intel no-match/stale/unavailable states all stay honestly at no_strong_indicators.
    return _make_decision(
        FinalVerdictCode.NO_STRONG_INDICATORS,
        "RULE_F_LEGIT_ML_AND_NO_STRONG_DOMAIN_WARNING",
        "Available checks completed without strong threat indicators (domain age, valid HTTPS, shared hosting, path mentions, or absence from security feeds neither prove safety nor confirm phishing).",
        has_conflict=False,
        policy_version=pv,
    )


def evaluate_decision_policy(
    ledger: EvidenceLedger,
    interp: InterpretationSummary,
    *,
    policy_version: str = ACTIVE_POLICY_VERSION,
) -> PolicyDecision:
    """Evaluate the requested policy version (defaults to active ``risk_policy_v2``)."""
    if policy_version == HISTORICAL_POLICY_V1_VERSION:
        return evaluate_decision_policy_v1(ledger, interp)
    return evaluate_decision_policy_v2(ledger, interp)
