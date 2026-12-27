"""Strict hostname-boundary official domain matcher for WebKnit.

Matching rules:
    * Exact match against verified lowercase ASCII hostnames (O(1) dict lookup).
    * Strict dot-boundary parent walk for domains whose ``match_policy`` permits
      verified subdomains (``exact_and_verified_subdomains``) or ``www`` only
      (``exact_and_www``).
    * Zero substring matching; ``paypal.com.attacker.example`` and
      ``notpaypal.com`` can never match ``paypal.com``.
    * Always preserves the semantic caveat that an official-domain identity match
      confirms hostname ownership, NOT the safety of every hosted page or UGC path.
"""

from __future__ import annotations

from backend.app.services.domain_intelligence.brand_registry import (
    IndexedOfficialDomain,
    LoadedBrandRegistry,
)
from backend.app.services.domain_intelligence.hostname_normalizer import NormalizedHostname
from backend.app.services.domain_intelligence.schemas import (
    AnalysisStatus,
    EvidenceCategory,
    OfficialDomainResult,
)


def _build_verified_result(
    matched: IndexedOfficialDomain,
    match_type: str,
    evidence_category: EvidenceCategory,
    reason_code: str,
    explanation: str,
) -> OfficialDomainResult:
    org = matched.organization
    dom = matched.domain
    return OfficialDomainResult(
        status=AnalysisStatus.VERIFIED,
        evidence_category=evidence_category,
        brand_id=org.brand_id,
        display_name=org.display_name,
        category=org.category,
        matched_domain=dom.hostname,
        domain_role=dom.domain_role,
        match_type=match_type,
        match_policy=dom.match_policy,
        source_url=dom.source_url,
        verified_at=dom.verified_at.isoformat(),
        hosts_user_generated_content=org.hosts_user_generated_content,
        verified_domain_does_not_imply_page_safety=True,
        ownership_scope=dom.ownership_scope,
        reason_code=reason_code,
        explanation=explanation,
    )


def match_official_domain(
    normalized_host: NormalizedHostname,
    registry: LoadedBrandRegistry,
) -> OfficialDomainResult:
    """Match a normalized destination hostname against verified official domains."""
    if not normalized_host.is_valid:
        return OfficialDomainResult(
            status=AnalysisStatus.INVALID_INPUT,
            evidence_category=EvidenceCategory.NO_VERIFIED_BRAND_MATCH,
            reason_code="INVALID_OR_MALFORMED_HOSTNAME",
            explanation=(
                f"Hostname could not be validated for official-domain matching "
                f"({normalized_host.idna_error or 'invalid_hostname'})."
            ),
        )

    if normalized_host.is_ip:
        return OfficialDomainResult(
            status=AnalysisStatus.NOT_APPLICABLE,
            evidence_category=EvidenceCategory.NO_VERIFIED_BRAND_MATCH,
            reason_code="IP_ADDRESS_LITERAL_HOST",
            explanation=(
                "Destination host is an IP address literal rather than a DNS domain name; "
                "official-domain registry matching is not applicable."
            ),
        )

    ascii_host = normalized_host.ascii_hostname

    # 1. Exact official-domain match (O(1))
    exact = registry.exact_hostname_map.get(ascii_host)
    if exact is not None:
        return _build_verified_result(
            matched=exact,
            match_type="exact_domain",
            evidence_category=EvidenceCategory.BRAND_EXACT_MATCH,
            reason_code="VERIFIED_OFFICIAL_EXACT_DOMAIN",
            explanation=(
                f"Hostname '{ascii_host}' exactly matches verified official domain "
                f"'{exact.hostname}' owned by {exact.organization.display_name}. "
                "Domain verification confirms ownership only and does not guarantee page safety."
            ),
        )

    # 2. Strict dot-boundary parent walk (longest parent first, e.g. aws.amazon.com before amazon.com,
    #    and sbi.bank.in for onlinesbi.sbi.bank.in)
    labels = ascii_host.split(".")
    for idx in range(1, len(labels)):
        parent_candidate = ".".join(labels[idx:])

        # exact_and_www policy: permits only direct www.<verified_domain>
        www_entry = registry.www_only_map.get(parent_candidate)
        if www_entry is not None and idx == 1 and labels[0] == "www":
            return _build_verified_result(
                matched=www_entry,
                match_type="official_www_subdomain",
                evidence_category=EvidenceCategory.BRAND_OFFICIAL_SUBDOMAIN_MATCH,
                reason_code="VERIFIED_OFFICIAL_WWW_SUBDOMAIN",
                explanation=(
                    f"Hostname '{ascii_host}' matches the permitted 'www.' subdomain of verified "
                    f"official domain '{www_entry.hostname}' ({www_entry.organization.display_name}). "
                    "Domain verification confirms ownership only and does not guarantee page safety."
                ),
            )

        # exact_and_verified_subdomains policy: permits any strict subdomain beneath verified domain
        sub_entry = registry.subdomain_parent_map.get(parent_candidate)
        if sub_entry is not None:
            return _build_verified_result(
                matched=sub_entry,
                match_type="official_subdomain",
                evidence_category=EvidenceCategory.BRAND_OFFICIAL_SUBDOMAIN_MATCH,
                reason_code="VERIFIED_OFFICIAL_SUBDOMAIN",
                explanation=(
                    f"Hostname '{ascii_host}' is a strict subdomain of verified official domain "
                    f"'{sub_entry.hostname}' ({sub_entry.organization.display_name}). "
                    "Domain verification confirms domain ownership only and does not guarantee page safety."
                ),
            )

    return OfficialDomainResult(
        status=AnalysisStatus.NOT_VERIFIED,
        evidence_category=EvidenceCategory.NO_VERIFIED_BRAND_MATCH,
        reason_code="NO_VERIFIED_OFFICIAL_DOMAIN_MATCH",
        explanation=(
            f"Hostname '{ascii_host}' does not match any verified official domain in the "
            f"WebKnit Brand Registry (v{registry.registry_version})."
        ),
    )
