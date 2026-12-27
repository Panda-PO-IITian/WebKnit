"""Structured evidence assembler for WebKnit Domain Intelligence.

Combines parsed domain metadata, official-domain match status, brand
impersonation/lookalike/mention findings, UTS #39 IDN analysis, and
shared-hosting classification into one validated ``DomainIntelligenceResponse``
without generating any final phishing verdict or risk score.
"""

from __future__ import annotations

import idna
import tldextract

from backend.app.services.domain_intelligence.brand_registry import (
    LoadedBrandRegistry,
    LoadedSharedHostingRegistry,
)
from backend.app.services.domain_intelligence.domain_parser import ParsedUrlContext
from backend.app.services.domain_intelligence.hostname_normalizer import NormalizedHostname
from backend.app.services.domain_intelligence.schemas import (
    AnalysisMetadata,
    AnalysisStatus,
    BrandAnalysisResult,
    BrandImpersonationCandidate,
    BrandMentionEvidence,
    DomainAnalysisResult,
    DomainIntelligenceResponse,
    EvidenceCategory,
    EvidenceItem,
    HostingAnalysisResult,
    HostingClassification,
    IdnAnalysisResult,
    OfficialDomainResult,
)

ANALYZER_VERSION = "1.0.0"


def build_domain_intelligence_response(
    *,
    parsed: ParsedUrlContext,
    normalized_host: NormalizedHostname,
    brand_registry: LoadedBrandRegistry,
    hosting_registry: LoadedSharedHostingRegistry,
    official_domain: OfficialDomainResult,
    impersonations: list[BrandImpersonationCandidate],
    lookalikes: list[BrandImpersonationCandidate],
    mentions: list[BrandMentionEvidence],
    idn_result: IdnAnalysisResult,
    hosting_result: HostingAnalysisResult,
) -> DomainIntelligenceResponse:
    """Assemble a deterministic, Pydantic-validated DomainIntelligenceResponse."""
    # 1. Domain analysis block
    parse_error = parsed.netloc_error or normalized_host.idna_error or parsed.normalized.parse_error
    is_valid_host = normalized_host.is_valid and parsed.netloc_error is None

    domain_analysis = DomainAnalysisResult(
        original_hostname=normalized_host.original_hostname,
        cleaned_hostname=normalized_host.cleaned_hostname,
        ascii_hostname=normalized_host.ascii_hostname,
        unicode_hostname=normalized_host.unicode_hostname,
        registrable_domain=parsed.normalized.registrable_domain if is_valid_host else "",
        public_suffix=parsed.normalized.suffix if is_valid_host else "",
        subdomain=parsed.normalized.subdomain if is_valid_host else "",
        host_type=parsed.normalized.host_type if is_valid_host else "malformed",
        port=parsed.normalized.port,
        has_explicit_port=parsed.normalized.has_explicit_port,
        has_userinfo=parsed.has_userinfo,
        userinfo=parsed.userinfo,
        is_ip=normalized_host.is_ip,
        is_valid_host=is_valid_host,
        parse_error=parse_error,
    )

    # 2. Brand analysis category & status (strict precedence; path/query mentions NEVER escalate)
    if not is_valid_host:
        brand_status = AnalysisStatus.INVALID_INPUT
        brand_category = EvidenceCategory.NO_VERIFIED_BRAND_MATCH
    elif normalized_host.is_ip:
        brand_status = AnalysisStatus.NOT_APPLICABLE
        brand_category = EvidenceCategory.NO_VERIFIED_BRAND_MATCH
    elif official_domain.status == AnalysisStatus.VERIFIED:
        brand_status = AnalysisStatus.VERIFIED
        brand_category = official_domain.evidence_category
    elif impersonations:
        brand_status = AnalysisStatus.INCONCLUSIVE
        brand_category = EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION
    elif lookalikes:
        brand_status = AnalysisStatus.INCONCLUSIVE
        brand_category = EvidenceCategory.POSSIBLE_BRAND_LOOKALIKE
    elif mentions:
        brand_status = AnalysisStatus.NOT_VERIFIED
        brand_category = EvidenceCategory.BRAND_MENTION_ONLY
    else:
        brand_status = AnalysisStatus.NOT_VERIFIED
        brand_category = EvidenceCategory.NO_VERIFIED_BRAND_MATCH

    summary_codes: list[str] = []
    for item in impersonations:
        if item.reason_code not in summary_codes:
            summary_codes.append(item.reason_code)
    for item in lookalikes:
        if item.reason_code not in summary_codes:
            summary_codes.append(item.reason_code)
    for m in mentions:
        if m.reason_code not in summary_codes:
            summary_codes.append(m.reason_code)
    if not summary_codes:
        summary_codes.append(official_domain.reason_code)

    brand_analysis = BrandAnalysisResult(
        status=brand_status,
        evidence_category=brand_category,
        possible_impersonations=impersonations,
        possible_lookalikes=lookalikes,
        brand_mentions=mentions,
        summary_reason_codes=summary_codes,
    )

    # 3. Atomic structured evidence trail for Block 7 explanation engine
    evidence: list[EvidenceItem] = []

    if official_domain.status == AnalysisStatus.VERIFIED:
        evidence.append(
            EvidenceItem(
                component="official_domain_matcher",
                evidence_category=official_domain.evidence_category,
                reason_code=official_domain.reason_code,
                status=AnalysisStatus.VERIFIED,
                detail=official_domain.explanation,
                matched_brand_id=official_domain.brand_id,
                matched_label=official_domain.matched_domain,
                source_url=official_domain.source_url,
            )
        )
    elif official_domain.status in {AnalysisStatus.INVALID_INPUT, AnalysisStatus.NOT_APPLICABLE}:
        evidence.append(
            EvidenceItem(
                component="official_domain_matcher",
                evidence_category=EvidenceCategory.NO_VERIFIED_BRAND_MATCH,
                reason_code=official_domain.reason_code,
                status=official_domain.status,
                detail=official_domain.explanation,
            )
        )

    for imp in impersonations:
        evidence.append(
            EvidenceItem(
                component="typosquatting_detector",
                evidence_category=imp.evidence_category,
                reason_code=imp.reason_code,
                status=AnalysisStatus.INCONCLUSIVE,
                detail=imp.detail,
                matched_brand_id=imp.brand_id,
                matched_label=imp.matched_hostname_label,
            )
        )

    for look in lookalikes:
        evidence.append(
            EvidenceItem(
                component="typosquatting_detector",
                evidence_category=look.evidence_category,
                reason_code=look.reason_code,
                status=AnalysisStatus.INCONCLUSIVE,
                detail=look.detail,
                matched_brand_id=look.brand_id,
                matched_label=look.matched_hostname_label,
            )
        )

    for conf in idn_result.possible_confusables:
        evidence.append(
            EvidenceItem(
                component="idn_analyzer",
                evidence_category=EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION,
                reason_code=conf.reason_code,
                status=AnalysisStatus.INCONCLUSIVE,
                detail=conf.detail,
                matched_brand_id=conf.brand_id,
                matched_label=conf.hostname_label_unicode,
            )
        )

    if idn_result.has_mixed_scripts and not idn_result.possible_confusables:
        evidence.append(
            EvidenceItem(
                component="idn_analyzer",
                evidence_category=EvidenceCategory.NO_VERIFIED_BRAND_MATCH,
                reason_code="IDN_MIXED_SCRIPT_LABEL",
                status=AnalysisStatus.INCONCLUSIVE,
                detail=(
                    f"Hostname '{idn_result.unicode_hostname}' mixes incompatible Unicode scripts "
                    f"({', '.join(idn_result.scripts_detected)}) inside a single DNS label."
                ),
                matched_label=idn_result.unicode_hostname,
            )
        )

    if hosting_result.hosting_classification == HostingClassification.USER_CONTROLLED_TENANT:
        evidence.append(
            EvidenceItem(
                component="shared_hosting_detector",
                evidence_category=brand_category,
                reason_code=hosting_result.reason_code,
                status=AnalysisStatus.VERIFIED,
                detail=(
                    f"Hostname '{normalized_host.ascii_hostname}' is a user-controlled tenant "
                    f"('{hosting_result.tenant_domain}') on {hosting_result.provider_name} "
                    f"({hosting_result.hosting_type})."
                ),
                matched_label=hosting_result.tenant_domain,
                source_url=hosting_result.documentation_url,
            )
        )
    elif hosting_result.hosting_classification == HostingClassification.OFFICIAL_PROVIDER_ROOT:
        evidence.append(
            EvidenceItem(
                component="shared_hosting_detector",
                evidence_category=brand_category,
                reason_code=hosting_result.reason_code,
                status=AnalysisStatus.VERIFIED,
                detail=(
                    f"Hostname '{normalized_host.ascii_hostname}' is the official root domain of "
                    f"hosting provider {hosting_result.provider_name}."
                ),
                matched_label=normalized_host.ascii_hostname,
                source_url=hosting_result.documentation_url,
            )
        )

    for m in mentions:
        evidence.append(
            EvidenceItem(
                component="brand_mention_detector",
                evidence_category=EvidenceCategory.BRAND_MENTION_ONLY,
                reason_code=m.reason_code,
                status=AnalysisStatus.NOT_VERIFIED,
                detail=m.detail,
                matched_brand_id=m.brand_id,
                matched_label=m.matched_token,
            )
        )

    # 4. Top-level analysis status & primary category
    if not is_valid_host:
        overall_status = AnalysisStatus.INVALID_INPUT
        primary_category = EvidenceCategory.NO_VERIFIED_BRAND_MATCH
    elif normalized_host.is_ip:
        overall_status = AnalysisStatus.NOT_APPLICABLE
        primary_category = EvidenceCategory.NO_VERIFIED_BRAND_MATCH
    elif official_domain.status == AnalysisStatus.VERIFIED:
        overall_status = AnalysisStatus.VERIFIED
        primary_category = official_domain.evidence_category
    elif impersonations or lookalikes or idn_result.has_mixed_scripts or idn_result.possible_confusables:
        overall_status = AnalysisStatus.INCONCLUSIVE
        primary_category = (
            EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION
            if (impersonations or idn_result.possible_confusables)
            else (
                EvidenceCategory.POSSIBLE_BRAND_LOOKALIKE
                if lookalikes
                else EvidenceCategory.NO_VERIFIED_BRAND_MATCH
            )
        )
    elif mentions:
        overall_status = AnalysisStatus.NOT_VERIFIED
        primary_category = EvidenceCategory.BRAND_MENTION_ONLY
    else:
        overall_status = AnalysisStatus.NOT_VERIFIED
        primary_category = EvidenceCategory.NO_VERIFIED_BRAND_MATCH

    metadata = AnalysisMetadata(
        registry_version=brand_registry.registry_version,
        shared_hosting_registry_version=hosting_registry.registry_version,
        analyzer_version=ANALYZER_VERSION,
        unicode_version=idn_result.unicode_version,
        idna_library_version=getattr(idna, "__version__", "unknown"),
        psl_library_version=getattr(tldextract, "__version__", "unknown"),
        offline_only=True,
        contains_final_verdict=False,
    )

    return DomainIntelligenceResponse(
        input_url=parsed.raw_url,
        normalized_url=parsed.normalized.normalized_url,
        analysis_status=overall_status,
        primary_evidence_category=primary_category,
        domain_analysis=domain_analysis,
        official_domain=official_domain,
        brand_analysis=brand_analysis,
        idn_analysis=idn_result,
        hosting_analysis=hosting_result,
        evidence=evidence,
        metadata=metadata,
    )
