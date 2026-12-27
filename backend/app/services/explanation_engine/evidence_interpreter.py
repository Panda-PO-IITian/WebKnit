"""Structured evidence interpreter extracting policy-ready facts from an ``EvidenceLedger``.

Supports both Block 7 offline evidence (ML + Domain Intelligence + visible URL
wording) and Block 8 opt-in live evidence (DNS, RDAP, TLS, Redirects, bounded
static HTML inspection, and consent-gated external Threat Intelligence).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from backend.app.services.explanation_engine.evidence_models import (
    EvidenceDirection,
    EvidenceLedger,
    EvidenceScope,
    EvidenceSourceType,
    EvidenceStatus,
    EvidenceStrength,
    NormalizedEvidenceItem,
)

IMPERSONATION_REASON_CODES: frozenset[str] = frozenset(
    {
        "DECEPTIVE_USERINFO_BRAND_SPOOF",
        "OFFICIAL_DOMAIN_EMBEDDED_IN_HOSTNAME",
        "IDN_HOMOGLYPH_CONFUSABLE",
        "BRAND_WITH_SECURITY_KEYWORDS",
        "BRAND_IN_DECEPTIVE_SUBDOMAIN",
        "HYPHENATED_BRAND_IMITATION",
        "BRAND_EMBEDDED_IN_REGISTRABLE_DOMAIN",
        "BRAND_EMBEDDED_IN_HOSTNAME",
    }
)

LOOKALIKE_REASON_CODES: frozenset[str] = frozenset(
    {
        "LOOKALIKE_CHAR_SUBSTITUTION",
        "LOOKALIKE_MISSING_CHAR",
        "LOOKALIKE_REPEATED_CHAR",
        "LOOKALIKE_TRANSPOSITION",
        "LOOKALIKE_EDIT_DISTANCE",
    }
)

OFFICIAL_DOMAIN_REASON_CODES: frozenset[str] = frozenset(
    {
        "OFFICIAL_DOMAIN_EXACT_MATCH",
        "OFFICIAL_DOMAIN_SUBDOMAIN_MATCH",
    }
)

AUTHORITATIVE_THREAT_REASON_CODES: frozenset[str] = frozenset(
    {
        "THREAT_INTEL_AUTHORITATIVE_MATCH",
        "THREAT_INTEL_PHISHING_MATCH",
        "THREAT_INTEL_MALWARE_MATCH",
        "THREAT_INTEL_WEBRISK_MATCH",
    }
)

TLS_CONCERNING_REASON_CODES: frozenset[str] = frozenset(
    {
        "TLS_CERTIFICATE_EXPIRED",
        "TLS_HOSTNAME_MISMATCH",
        "TLS_UNTRUSTED_CHAIN",
        "TLS_SELF_SIGNED",
    }
)

REDIRECT_CONCERNING_REASON_CODES: frozenset[str] = frozenset(
    {
        "REDIRECT_HTTPS_DOWNGRADE",
        "REDIRECT_BLOCKED_RESTRICTED_TARGET",
        "REDIRECT_LOOP_DETECTED",
    }
)


@dataclass(frozen=True)
class InterpretationSummary:
    """Deterministic structured interpretation of one scan's ``EvidenceLedger``."""

    is_invalid_input: bool
    invalid_input_item: NormalizedEvidenceItem | None

    # ML Classifier State
    ml_item: NormalizedEvidenceItem | None
    ml_available: bool
    ml_predicted_phishing: bool
    ml_predicted_legitimate: bool
    ml_error_or_inconsistent: bool

    # Domain Intelligence State
    domain_available: bool
    domain_unavailable_item: NormalizedEvidenceItem | None
    official_domain_item: NormalizedEvidenceItem | None
    impersonation_items: tuple[NormalizedEvidenceItem, ...] = field(default_factory=tuple)
    lookalike_items: tuple[NormalizedEvidenceItem, ...] = field(default_factory=tuple)
    mixed_script_items: tuple[NormalizedEvidenceItem, ...] = field(default_factory=tuple)
    ip_literal_item: NormalizedEvidenceItem | None = None
    unknown_domain_item: NormalizedEvidenceItem | None = None
    path_query_mention_items: tuple[NormalizedEvidenceItem, ...] = field(default_factory=tuple)
    shared_hosting_tenant_item: NormalizedEvidenceItem | None = None
    provider_root_item: NormalizedEvidenceItem | None = None
    observed_auth_wording_item: NormalizedEvidenceItem | None = None

    # Block 8 Live Security Evidence State
    authoritative_threat_intel_items: tuple[NormalizedEvidenceItem, ...] = field(
        default_factory=tuple
    )
    domain_wide_threat_intel_items: tuple[NormalizedEvidenceItem, ...] = field(
        default_factory=tuple
    )
    stale_threat_intel_items: tuple[NormalizedEvidenceItem, ...] = field(default_factory=tuple)
    no_match_threat_intel_items: tuple[NormalizedEvidenceItem, ...] = field(default_factory=tuple)
    ti_consent_or_privacy_items: tuple[NormalizedEvidenceItem, ...] = field(default_factory=tuple)
    dns_item: NormalizedEvidenceItem | None = None
    rdap_item: NormalizedEvidenceItem | None = None
    rdap_recent_item: NormalizedEvidenceItem | None = None
    tls_valid_item: NormalizedEvidenceItem | None = None
    tls_concerning_item: NormalizedEvidenceItem | None = None
    redirect_concerning_item: NormalizedEvidenceItem | None = None
    redirect_cross_domain_item: NormalizedEvidenceItem | None = None
    html_external_cred_form_item: NormalizedEvidenceItem | None = None
    html_login_form_item: NormalizedEvidenceItem | None = None
    html_inspected_item: NormalizedEvidenceItem | None = None

    # Derived Policy & Contradiction Flags
    has_conflicting_signals: bool = False
    conflict_description: str | None = None
    unavailable_checks: tuple[str, ...] = field(default_factory=tuple)
    not_requested_checks: tuple[str, ...] = field(default_factory=tuple)
    live_checks_executed_count: int = 0

    @property
    def has_official_domain(self) -> bool:
        return self.official_domain_item is not None

    @property
    def official_brand_name(self) -> str | None:
        if self.official_domain_item is None:
            return None
        return (
            str(
                self.official_domain_item.details.get("display_name")
                or self.official_domain_item.details.get("brand_id")
                or ""
            )
            or None
        )

    @property
    def official_domain_hostname(self) -> str | None:
        if self.official_domain_item is None:
            return None
        val = self.official_domain_item.details.get("matched_domain")
        return str(val) if val else None

    @property
    def official_hosts_ugc(self) -> bool:
        if self.official_domain_item is None:
            return False
        return bool(self.official_domain_item.details.get("hosts_user_generated_content"))

    @property
    def has_impersonation(self) -> bool:
        return len(self.impersonation_items) > 0

    @property
    def has_lookalike(self) -> bool:
        return len(self.lookalike_items) > 0

    @property
    def has_mixed_script_only(self) -> bool:
        return len(self.mixed_script_items) > 0

    @property
    def has_strong_domain_warning(self) -> bool:
        return self.has_impersonation or self.has_lookalike

    @property
    def has_live_technical_concern(self) -> bool:
        """True when live TLS errors, unsafe redirects, or cross-domain credential forms appear."""
        return (
            self.tls_concerning_item is not None
            or self.redirect_concerning_item is not None
            or self.html_external_cred_form_item is not None
        )

    @property
    def primary_impersonation_or_lookalike(self) -> NormalizedEvidenceItem | None:
        if self.impersonation_items:
            return self.impersonation_items[0]
        if self.lookalike_items:
            return self.lookalike_items[0]
        return None


def interpret_evidence_ledger(ledger: EvidenceLedger) -> InterpretationSummary:
    """Interpret all normalized offline and live evidence items deterministically."""
    invalid_item: NormalizedEvidenceItem | None = None
    ml_item: NormalizedEvidenceItem | None = None
    dom_unavail_item: NormalizedEvidenceItem | None = None
    official_item: NormalizedEvidenceItem | None = None
    impersonations: list[NormalizedEvidenceItem] = []
    lookalikes: list[NormalizedEvidenceItem] = []
    mixed_scripts: list[NormalizedEvidenceItem] = []
    ip_item: NormalizedEvidenceItem | None = None
    unknown_dom_item: NormalizedEvidenceItem | None = None
    path_query_mentions: list[NormalizedEvidenceItem] = []
    shared_tenant_item: NormalizedEvidenceItem | None = None
    provider_root_item: NormalizedEvidenceItem | None = None
    auth_wording_item: NormalizedEvidenceItem | None = None

    # Block 8 live items
    authoritative_exact_ti: list[NormalizedEvidenceItem] = []
    authoritative_domain_ti: list[NormalizedEvidenceItem] = []
    stale_ti: list[NormalizedEvidenceItem] = []
    no_match_ti: list[NormalizedEvidenceItem] = []
    ti_privacy_items: list[NormalizedEvidenceItem] = []
    dns_item: NormalizedEvidenceItem | None = None
    rdap_item: NormalizedEvidenceItem | None = None
    rdap_recent_item: NormalizedEvidenceItem | None = None
    tls_valid_item: NormalizedEvidenceItem | None = None
    tls_concerning_item: NormalizedEvidenceItem | None = None
    redirect_concerning_item: NormalizedEvidenceItem | None = None
    redirect_cross_domain_item: NormalizedEvidenceItem | None = None
    html_external_cred_form_item: NormalizedEvidenceItem | None = None
    html_login_form_item: NormalizedEvidenceItem | None = None
    html_inspected_item: NormalizedEvidenceItem | None = None

    for item in ledger.items:
        code = item.reason_code
        if code in {"INVALID_OR_UNSUPPORTED_URL", "DOMAIN_INVALID_INPUT"}:
            if invalid_item is None:
                invalid_item = item
            continue

        if item.source == EvidenceSourceType.ML_CLASSIFIER:
            if ml_item is None:
                ml_item = item
            continue

        if item.source == EvidenceSourceType.URL_STRUCTURE:
            if code == "URL_OBSERVED_AUTH_WORDING" and auth_wording_item is None:
                auth_wording_item = item
            continue

        if item.source == EvidenceSourceType.DOMAIN_INTELLIGENCE:
            if code in {"DOMAIN_SERVICE_UNAVAILABLE", "DOMAIN_ANALYSIS_FAILED"}:
                dom_unavail_item = item
            elif code in OFFICIAL_DOMAIN_REASON_CODES and official_item is None:
                official_item = item
            elif code in IMPERSONATION_REASON_CODES:
                impersonations.append(item)
            elif code in LOOKALIKE_REASON_CODES:
                lookalikes.append(item)
            elif code == "IDN_MIXED_SCRIPT_LABEL":
                mixed_scripts.append(item)
            elif code == "IP_ADDRESS_LITERAL_HOST":
                ip_item = item
            elif code == "NO_VERIFIED_OFFICIAL_DOMAIN_MATCH":
                unknown_dom_item = item
            elif code in {"BRAND_MENTION_IN_PATH", "BRAND_MENTION_IN_QUERY"}:
                path_query_mentions.append(item)
            elif code == "SHARED_HOSTING_USER_TENANT":
                shared_tenant_item = item
            elif code == "OFFICIAL_SHARED_HOSTING_PROVIDER_ROOT":
                provider_root_item = item
            continue

        if item.source == EvidenceSourceType.DNS:
            dns_item = item
            continue

        if item.source == EvidenceSourceType.RDAP:
            rdap_item = item
            if code == "RDAP_RECENTLY_REGISTERED":
                rdap_recent_item = item
            continue

        if item.source == EvidenceSourceType.TLS:
            if code == "TLS_CERTIFICATE_VALID":
                tls_valid_item = item
            elif code in TLS_CONCERNING_REASON_CODES:
                tls_concerning_item = item
            continue

        if item.source == EvidenceSourceType.REDIRECT_ANALYSIS:
            if code in REDIRECT_CONCERNING_REASON_CODES:
                redirect_concerning_item = item
            elif code == "REDIRECT_CROSS_DOMAIN":
                redirect_cross_domain_item = item
            continue

        if item.source == EvidenceSourceType.LIVE_PAGE_INSPECTION:
            html_inspected_item = item
            if code == "HTML_SUSPICIOUS_EXTERNAL_CREDENTIAL_FORM":
                html_external_cred_form_item = item
            elif code == "HTML_LOGIN_FORM_PRESENT":
                html_login_form_item = item
            continue

        if item.source == EvidenceSourceType.THREAT_INTELLIGENCE:
            if (
                code in AUTHORITATIVE_THREAT_REASON_CODES
                and item.status == EvidenceStatus.POSITIVE
                and item.direction == EvidenceDirection.CONCERNING
                and item.strength == EvidenceStrength.STRONG
                and item.details.get("authoritative") is True
                and item.details.get("fresh") is True
            ):
                if item.scope == EvidenceScope.REGISTRABLE_DOMAIN:
                    authoritative_domain_ti.append(item)
                else:
                    authoritative_exact_ti.append(item)
            elif code == "THREAT_INTEL_STALE_MATCH":
                stale_ti.append(item)
            elif code == "THREAT_INTEL_NO_MATCH":
                no_match_ti.append(item)
            elif code in {
                "THREAT_INTEL_CONSENT_REQUIRED",
                "THREAT_INTEL_PRIVACY_SKIPPED_SENSITIVE_URL",
            }:
                ti_privacy_items.append(item)

    ml_available = (
        ml_item is not None
        and ml_item.status in {EvidenceStatus.POSITIVE, EvidenceStatus.NEGATIVE}
        and ml_item.reason_code in {"ML_PHISHING_PATTERN_FLAG", "ML_LEGITIMATE_PATTERN_RESULT"}
    )
    ml_phishing = ml_available and ml_item is not None and ml_item.reason_code == "ML_PHISHING_PATTERN_FLAG"
    ml_legitimate = ml_available and ml_item is not None and ml_item.reason_code == "ML_LEGITIMATE_PATTERN_RESULT"
    ml_error_or_inconsistent = (
        ml_item is not None and ml_item.status in {EvidenceStatus.ERROR, EvidenceStatus.UNAVAILABLE}
    )

    domain_available = dom_unavail_item is None and invalid_item is None and (
        official_item is not None
        or bool(impersonations)
        or bool(lookalikes)
        or bool(mixed_scripts)
        or ip_item is not None
        or unknown_dom_item is not None
        or bool(path_query_mentions)
        or shared_tenant_item is not None
        or provider_root_item is not None
    )

    # Contradiction detection across offline AND live security evidence
    has_conflict = False
    conflict_desc: str | None = None
    has_live_concern = (
        tls_concerning_item is not None
        or redirect_concerning_item is not None
        or html_external_cred_form_item is not None
    )

    if (authoritative_exact_ti or authoritative_domain_ti) and official_item is not None:
        has_conflict = True
        conflict_desc = (
            "An external threat-intelligence provider flagged this resource even though "
            "the hostname matches a verified official organisation domain."
        )
    elif ml_phishing and official_item is not None:
        has_conflict = True
        conflict_desc = (
            "The URL-pattern classifier flagged phishing patterns while domain intelligence "
            "independently verified an official organisation domain."
        )
    elif ml_legitimate and (impersonations or lookalikes or mixed_scripts):
        has_conflict = True
        conflict_desc = (
            "Domain intelligence detected a concerning brand-impersonation, lookalike, or "
            "mixed-script pattern while the URL-pattern classifier did not flag phishing."
        )
    elif official_item is not None and has_live_concern:
        has_conflict = True
        conflict_desc = (
            "Live security checks detected a technical warning on a hostname matching a "
            "verified official organisation domain."
        )

    unavailable: list[str] = []
    if not ml_available and invalid_item is None:
        unavailable.append("ml_classifier")
    if not domain_available and invalid_item is None:
        unavailable.append("domain_intelligence")

    not_requested = [
        str(slot.source_name)
        for slot in ledger.future_check_slots
        if slot.check_status == EvidenceStatus.NOT_REQUESTED
    ]
    executed_live_count = sum(1 for slot in ledger.future_check_slots if slot.checked)

    return InterpretationSummary(
        is_invalid_input=invalid_item is not None,
        invalid_input_item=invalid_item,
        ml_item=ml_item,
        ml_available=ml_available,
        ml_predicted_phishing=ml_phishing,
        ml_predicted_legitimate=ml_legitimate,
        ml_error_or_inconsistent=ml_error_or_inconsistent,
        domain_available=domain_available,
        domain_unavailable_item=dom_unavail_item,
        official_domain_item=official_item,
        impersonation_items=tuple(impersonations),
        lookalike_items=tuple(lookalikes),
        mixed_script_items=tuple(mixed_scripts),
        ip_literal_item=ip_item,
        unknown_domain_item=unknown_dom_item,
        path_query_mention_items=tuple(path_query_mentions),
        shared_hosting_tenant_item=shared_tenant_item,
        provider_root_item=provider_root_item,
        observed_auth_wording_item=auth_wording_item,
        authoritative_threat_intel_items=tuple(authoritative_exact_ti),
        domain_wide_threat_intel_items=tuple(authoritative_domain_ti),
        stale_threat_intel_items=tuple(stale_ti),
        no_match_threat_intel_items=tuple(no_match_ti),
        ti_consent_or_privacy_items=tuple(ti_privacy_items),
        dns_item=dns_item,
        rdap_item=rdap_item,
        rdap_recent_item=rdap_recent_item,
        tls_valid_item=tls_valid_item,
        tls_concerning_item=tls_concerning_item,
        redirect_concerning_item=redirect_concerning_item,
        redirect_cross_domain_item=redirect_cross_domain_item,
        html_external_cred_form_item=html_external_cred_form_item,
        html_login_form_item=html_login_form_item,
        html_inspected_item=html_inspected_item,
        has_conflicting_signals=has_conflict,
        conflict_description=conflict_desc,
        unavailable_checks=tuple(unavailable),
        not_requested_checks=tuple(not_requested),
        live_checks_executed_count=executed_live_count,
    )
