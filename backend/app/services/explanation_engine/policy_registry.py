"""Versioned policy registry preserving ``risk_policy_v1`` and activating ``risk_policy_v2``.

Maintains a transparent changelog between ``risk_policy_v1`` (Block 7 offline-only)
and ``risk_policy_v2`` (Block 8 opt-in live security intelligence integration).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from backend.app.services.explanation_engine.evidence_models import (
    FUTURE_BLOCK8_SOURCES,
    EvidenceSourceType,
)
from backend.app.services.explanation_engine.verdict_schemas import FinalVerdictCode

HISTORICAL_POLICY_V1_VERSION = "risk_policy_v1"
ACTIVE_POLICY_VERSION = "risk_policy_v2"
ACTIVE_EXPLANATION_VERSION = "explanation_v2"


@dataclass(frozen=True)
class EvidenceSourceRegistration:
    """Metadata describing a registered WebKnit evidence source."""

    source: EvidenceSourceType
    display_name: str
    active_in_block7: bool
    implemented_in_block: int
    can_trigger_likely_malicious: bool = False
    notes: str = ""


@dataclass(frozen=True)
class PolicyRuleDescriptor:
    """Documentation record for one deterministic rule inside a risk decision policy."""

    rule_id: str
    priority: int
    target_verdict: FinalVerdictCode
    summary: str
    reserved_for_future_block8: bool = False


@dataclass(frozen=True)
class PolicyVersionSpec:
    """Complete immutable specification for one versioned decision policy."""

    policy_version: str
    explanation_version: str
    offline_only: bool
    uses_arbitrary_numeric_weights: bool
    likely_malicious_policy_note: str
    rules: tuple[PolicyRuleDescriptor, ...]
    registered_sources: tuple[EvidenceSourceRegistration, ...] = field(default_factory=tuple)
    changelog_from_previous: tuple[str, ...] = field(default_factory=tuple)

    def to_public_dict(self) -> dict[str, Any]:
        """Return safe serializable metadata for Researcher View and audit reports."""
        return {
            "policy_version": self.policy_version,
            "explanation_version": self.explanation_version,
            "offline_only": self.offline_only,
            "uses_arbitrary_numeric_weights": self.uses_arbitrary_numeric_weights,
            "likely_malicious_policy_note": self.likely_malicious_policy_note,
            "rule_count": len(self.rules),
            "changelog_from_previous": list(self.changelog_from_previous),
            "rules": [
                {
                    "rule_id": r.rule_id,
                    "priority": r.priority,
                    "target_verdict": str(r.target_verdict),
                    "summary": r.summary,
                    "reserved_for_future_block8": r.reserved_for_future_block8,
                }
                for r in self.rules
            ],
            "registered_sources": [
                {
                    "source": str(s.source),
                    "display_name": s.display_name,
                    "active_in_block7": s.active_in_block7,
                    "implemented_in_block": s.implemented_in_block,
                    "can_trigger_likely_malicious": s.can_trigger_likely_malicious,
                    "notes": s.notes,
                }
                for s in self.registered_sources
            ],
        }


DEFAULT_SOURCE_REGISTRATIONS: tuple[EvidenceSourceRegistration, ...] = (
    EvidenceSourceRegistration(
        source=EvidenceSourceType.ML_CLASSIFIER,
        display_name="Statistical URL-Pattern ML Classifier",
        active_in_block7=True,
        implemented_in_block=3,
        can_trigger_likely_malicious=False,
        notes="Provisional Random Forest v1.0.0-block3 (threshold 0.40, uncalibrated benchmark-relative score).",
    ),
    EvidenceSourceRegistration(
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        display_name="Offline Domain & Brand Intelligence",
        active_in_block7=True,
        implemented_in_block=5,
        can_trigger_likely_malicious=False,
        notes="Verified brand registry (58 organisations), shared-hosting registry (20 providers), and Unicode 16.0.0 UTS #39 confusable checks.",
    ),
    EvidenceSourceRegistration(
        source=EvidenceSourceType.URL_STRUCTURE,
        display_name="Direct URL Syntax & Lexical Observation",
        active_in_block7=True,
        implemented_in_block=7,
        can_trigger_likely_malicious=False,
        notes="Strict validation and directly visible URL wording observations (never per-feature ML attribution).",
    ),
    EvidenceSourceRegistration(
        source=EvidenceSourceType.DNS,
        display_name="SSRF-Safe DNS Resolution Check",
        active_in_block7=False,
        implemented_in_block=8,
        can_trigger_likely_malicious=False,
        notes="Opt-in live check (default off) using dnspython absolute FQDN lookup and global-IP validation.",
    ),
    EvidenceSourceRegistration(
        source=EvidenceSourceType.RDAP,
        display_name="ICANN RDAP Domain Registration Check",
        active_in_block7=False,
        implemented_in_block=8,
        can_trigger_likely_malicious=False,
        notes="Opt-in live check (default off) using official IANA RDAP bootstrap over HTTPS; age alone never escalates.",
    ),
    EvidenceSourceRegistration(
        source=EvidenceSourceType.TLS,
        display_name="IP-Pinned TLS Certificate Inspection",
        active_in_block7=False,
        implemented_in_block=8,
        can_trigger_likely_malicious=False,
        notes="Opt-in live check (default off) using strict CERT_REQUIRED + SNI hostname verification on pinned TCP:443.",
    ),
    EvidenceSourceRegistration(
        source=EvidenceSourceType.REDIRECT_ANALYSIS,
        display_name="Manual Hop-by-Hop Redirect Analysis",
        active_in_block7=False,
        implemented_in_block=8,
        can_trigger_likely_malicious=False,
        notes="Opt-in live check (default off) with max 5 manually re-validated IP-pinned hops.",
    ),
    EvidenceSourceRegistration(
        source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
        display_name="Bounded Static HTML Inspection",
        active_in_block7=False,
        implemented_in_block=8,
        can_trigger_likely_malicious=False,
        notes="Opt-in live check (default off) using stdlib html.parser (512 KiB wire / 1 MiB decompressed, zero JS/sub-resources).",
    ),
    EvidenceSourceRegistration(
        source=EvidenceSourceType.THREAT_INTELLIGENCE,
        display_name="Consent-Gated External Threat Intelligence",
        active_in_block7=False,
        implemented_in_block=8,
        can_trigger_likely_malicious=True,
        notes="Opt-in external check requiring third_party_url_sharing_consent=true and privacy-gate approval; fresh, verified exact-URL matches may unlock likely_malicious under risk_policy_v2.",
    ),
)

RISK_POLICY_V1_RULES: tuple[PolicyRuleDescriptor, ...] = (
    PolicyRuleDescriptor(
        rule_id="RULE_INVALID_INPUT",
        priority=1,
        target_verdict=FinalVerdictCode.INVALID_INPUT,
        summary="Malformed, empty, oversized, or unsupported-scheme web address.",
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_FUTURE_AUTHORITATIVE_THREAT_INTEL",
        priority=2,
        target_verdict=FinalVerdictCode.LIKELY_MALICIOUS,
        summary="Reserved Block 8 extension: authoritative, fresh threat-intelligence confirmation without a contradicting verified official domain match.",
        reserved_for_future_block8=True,
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_I_BOTH_SERVICES_UNAVAILABLE",
        priority=3,
        target_verdict=FinalVerdictCode.INSUFFICIENT_INFORMATION,
        summary="Both ML classifier and domain intelligence are unavailable or errored.",
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_G1_MODEL_UNAVAILABLE_STRONG_DOMAIN_WARNING",
        priority=4,
        target_verdict=FinalVerdictCode.SUSPICIOUS,
        summary="ML classifier unavailable/errored, but domain intelligence found impersonation or lookalike warning evidence.",
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_G2_MODEL_UNAVAILABLE_NO_STRONG_WARNING",
        priority=5,
        target_verdict=FinalVerdictCode.INSUFFICIENT_INFORMATION,
        summary="ML classifier unavailable/errored and domain intelligence found no strong warning evidence.",
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_H1_DOMAIN_UNAVAILABLE_ML_PHISHING",
        priority=6,
        target_verdict=FinalVerdictCode.SUSPICIOUS,
        summary="Domain intelligence unavailable/errored while ML classifier flagged phishing patterns.",
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_H2_DOMAIN_UNAVAILABLE_ML_LEGITIMATE",
        priority=7,
        target_verdict=FinalVerdictCode.INSUFFICIENT_INFORMATION,
        summary="Domain intelligence unavailable/errored while ML classifier predicted legitimate.",
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_A_CONFLICTING_ML_AND_OFFICIAL_DOMAIN",
        priority=8,
        target_verdict=FinalVerdictCode.MIXED_SIGNALS,
        summary="ML classifier flagged phishing patterns while domain intelligence independently verified an official organisation domain.",
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_B_CORROBORATED_IMPERSONATION_OR_LOOKALIKE",
        priority=9,
        target_verdict=FinalVerdictCode.SUSPICIOUS,
        summary="ML classifier flagged phishing patterns AND domain intelligence found possible brand impersonation or lookalike.",
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_C1_STRONG_IMPERSONATION_DESPITE_LEGIT_ML",
        priority=10,
        target_verdict=FinalVerdictCode.SUSPICIOUS,
        summary="Domain intelligence found strong brand-impersonation evidence despite a legitimate ML prediction.",
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_C2_LOOKALIKE_OR_MIXED_SCRIPT_WITH_LEGIT_ML",
        priority=11,
        target_verdict=FinalVerdictCode.MIXED_SIGNALS,
        summary="Domain intelligence found a possible spelling lookalike or mixed-script label while ML predicted legitimate.",
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_D_ML_PHISHING_WITHOUT_DOMAIN_CORROBORATION",
        priority=12,
        target_verdict=FinalVerdictCode.SUSPICIOUS,
        summary="ML classifier flagged phishing patterns without independent domain impersonation corroboration.",
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_E_LEGIT_ML_AND_OFFICIAL_DOMAIN",
        priority=13,
        target_verdict=FinalVerdictCode.NO_STRONG_INDICATORS,
        summary="ML classifier predicted legitimate and domain intelligence confirmed an official organisation domain.",
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_F_LEGIT_ML_AND_NO_STRONG_DOMAIN_WARNING",
        priority=14,
        target_verdict=FinalVerdictCode.NO_STRONG_INDICATORS,
        summary="Both active checks completed without strong warnings (unknown domain, path/query mention, or shared hosting alone).",
    ),
)

POLICY_V1_TO_V2_CHANGELOG: tuple[str, ...] = (
    "Preserved all 14 offline risk_policy_v1 rules unchanged when live security checks are not requested.",
    "Activated RULE_V2_AUTHORITATIVE_EXACT_URL_THREAT_MATCH so fresh, verified exact-URL provider hits (PhishTank phishing, URLhaus malware distribution, Google Web Risk) can emit likely_malicious—including compromised pages or user-hosted content on official or shared platforms.",
    "Added RULE_V2_DOMAIN_WIDE_THREAT_CONFLICTS_OFFICIAL so broad domain-wide threat listings conflicting with a verified official organisation domain conservatively return mixed_signals rather than condemning every hosted page.",
    "Added RULE_V2_LIVE_TECHNICAL_SECURITY_CONCERN and RULE_V2_OFFICIAL_DOMAIN_WITH_LIVE_CONCERN for TLS validation failures (expired/mismatch/self-signed/untrusted chain), HTTPS->HTTP downgrades, blocked restricted redirect targets, and cross-domain credential forms.",
    "Enforced non-escalation guarantees for valid TLS (limited reassuring only), DNS records/NXDOMAIN, RDAP domain age alone, cross-domain redirects alone, neutral HTML login forms, and threat-intelligence no-match/stale/unavailable states.",
)

RISK_POLICY_V2_RULES: tuple[PolicyRuleDescriptor, ...] = (
    PolicyRuleDescriptor(
        rule_id="RULE_INVALID_INPUT",
        priority=1,
        target_verdict=FinalVerdictCode.INVALID_INPUT,
        summary="Malformed, empty, oversized, or unsupported-scheme web address.",
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_V2_AUTHORITATIVE_EXACT_URL_THREAT_MATCH",
        priority=2,
        target_verdict=FinalVerdictCode.LIKELY_MALICIOUS,
        summary=(
            "Fresh, verified, exact-URL threat-intelligence match (PhishTank, URLhaus malware, "
            "or Google Web Risk); distinguishes page-level compromise/UGC from domain ownership "
            "even on verified or shared-hosting platforms."
        ),
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_V2_DOMAIN_WIDE_THREAT_CONFLICTS_OFFICIAL",
        priority=3,
        target_verdict=FinalVerdictCode.MIXED_SIGNALS,
        summary=(
            "Broad registrable-domain threat listing conflicts with verified official domain "
            "ownership; conservatively returns mixed_signals instead of condemning all pages."
        ),
    ),
    *RISK_POLICY_V1_RULES[2:12],
    PolicyRuleDescriptor(
        rule_id="RULE_V2_OFFICIAL_DOMAIN_WITH_LIVE_CONCERN",
        priority=13,
        target_verdict=FinalVerdictCode.MIXED_SIGNALS,
        summary=(
            "Official verified domain with legitimate ML, but live checks found a TLS error, "
            "HTTPS->HTTP downgrade, blocked restricted redirect target, or external credential form."
        ),
    ),
    PolicyRuleDescriptor(
        rule_id="RULE_V2_LIVE_TECHNICAL_SECURITY_CONCERN",
        priority=14,
        target_verdict=FinalVerdictCode.SUSPICIOUS,
        summary=(
            "Unverified domain with legitimate ML, but live checks detected a TLS validation "
            "failure, HTTPS->HTTP downgrade, blocked restricted redirect target, or external "
            "credential-posting form."
        ),
    ),
    *RISK_POLICY_V1_RULES[12:],
)


@lru_cache(maxsize=1)
def get_policy_v1_spec() -> PolicyVersionSpec:
    """Return preserved historical Block 7 ``risk_policy_v1`` specification."""
    return PolicyVersionSpec(
        policy_version=HISTORICAL_POLICY_V1_VERSION,
        explanation_version="explanation_v1",
        offline_only=True,
        uses_arbitrary_numeric_weights=False,
        likely_malicious_policy_note=(
            "Under historical risk_policy_v1, likely_malicious was reserved for Block 8."
        ),
        rules=RISK_POLICY_V1_RULES,
        registered_sources=DEFAULT_SOURCE_REGISTRATIONS,
    )


@lru_cache(maxsize=1)
def get_active_policy_spec() -> PolicyVersionSpec:
    """Return cached immutable specification for active ``risk_policy_v2``."""
    return PolicyVersionSpec(
        policy_version=ACTIVE_POLICY_VERSION,
        explanation_version=ACTIVE_EXPLANATION_VERSION,
        offline_only=False,
        uses_arbitrary_numeric_weights=False,
        likely_malicious_policy_note=(
            "Under risk_policy_v2, likely_malicious is emitted ONLY when a fresh, verified, "
            "authoritative external threat-intelligence provider reports an eligible exact-URL "
            "match (PhishTank phishing, URLhaus malware distribution, or Google Web Risk). "
            "Offline ML scores, fuzzy lookalikes, domain age, shared hosting, stale listings, "
            "and provider errors alone never emit likely_malicious."
        ),
        rules=RISK_POLICY_V2_RULES,
        registered_sources=DEFAULT_SOURCE_REGISTRATIONS,
        changelog_from_previous=POLICY_V1_TO_V2_CHANGELOG,
    )


def get_registered_future_sources() -> tuple[EvidenceSourceType, ...]:
    """Return canonical Block 8 live security check sources."""
    return FUTURE_BLOCK8_SOURCES
