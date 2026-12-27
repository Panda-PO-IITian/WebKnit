"""Shared-hosting and multi-tenant platform detector (separate from Block 2 PSL).

Design rule:
    Block 2's ``ml/data/domain_extraction.py`` intentionally keeps
    ``include_psl_private_domains=False`` to preserve leakage-resistant ML split
    boundaries. This module implements a dedicated multi-tenant suffix policy
    strictly inside Block 5 domain intelligence to distinguish:
        1. Official provider root hostname (e.g. ``vercel.com``, ``wordpress.com``).
        2. User-controlled tenant hostname (e.g. ``alice.github.io``, ``example.pages.dev``).
        3. Verified organisation domain (not a third-party tenant).
        4. Unknown or custom domain (offline analysis cannot inspect CNAMEs/A records).
        5. Not applicable (IP literal or malformed hostname).
"""

from __future__ import annotations

from backend.app.services.domain_intelligence.brand_registry import (
    CompiledHostingProvider,
    LoadedSharedHostingRegistry,
)
from backend.app.services.domain_intelligence.hostname_normalizer import NormalizedHostname
from backend.app.services.domain_intelligence.schemas import (
    AnalysisStatus,
    ContentTrust,
    HostingAnalysisResult,
    HostingClassification,
    OfficialDomainResult,
)

_CUSTOM_DOMAIN_OFFLINE_LIMITATION = (
    "Offline suffix analysis cannot detect custom domains mapped to cloud or "
    "shared-hosting providers via DNS CNAME/A records (deferred to Block 8)."
)


def _extract_tenant_parts(
    ascii_host: str,
    suffix: str,
    provider: CompiledHostingProvider,
) -> tuple[str, str, str | None]:
    """Return (tenant_identifier, tenant_domain, sub_tenant_prefix) for a tenant hostname."""
    prefix = ascii_host[: -(len(suffix) + 1)]
    prefix_labels = prefix.split(".")

    # AWS Elastic Beanstalk uses <env>.<region>.elasticbeanstalk.com
    if suffix == "elasticbeanstalk.com" and len(prefix_labels) >= 2:
        tenant_id = prefix_labels[0]
        return (tenant_id, ascii_host, None)

    # Cloudflare Workers uses <worker>.<account-subdomain>.workers.dev or <account>.workers.dev
    if suffix == "workers.dev" and len(prefix_labels) >= 2:
        tenant_id = prefix_labels[-1]
        tenant_domain = f"{tenant_id}.{suffix}"
        sub_prefix = ".".join(prefix_labels[:-1]) or None
        return (tenant_id, tenant_domain, sub_prefix)

    # Standard multi-tenant boundary: label immediately left of hosted suffix
    # e.g. blog.example.blogspot.com -> tenant_id='example', tenant_domain='example.blogspot.com', sub='blog'
    tenant_id = prefix_labels[-1]
    tenant_domain = f"{tenant_id}.{suffix}"
    sub_prefix = ".".join(prefix_labels[:-1]) or None
    return (tenant_id, tenant_domain, sub_prefix)


def detect_shared_hosting(
    normalized_host: NormalizedHostname,
    hosting_registry: LoadedSharedHostingRegistry,
    official_domain_result: OfficialDomainResult,
) -> HostingAnalysisResult:
    """Classify the hosting and multi-tenant context of a normalized hostname."""
    if not normalized_host.is_valid:
        return HostingAnalysisResult(
            status=AnalysisStatus.INVALID_INPUT,
            is_shared_hosting=False,
            hosting_classification=HostingClassification.NOT_APPLICABLE,
            content_trust=ContentTrust.NOT_APPLICABLE,
            reason_code="INVALID_HOSTNAME_FOR_HOSTING_ANALYSIS",
            limitations=["Hostname syntax or IDNA normalization failed; hosting context cannot be assessed."],
        )

    if normalized_host.is_ip:
        return HostingAnalysisResult(
            status=AnalysisStatus.NOT_APPLICABLE,
            is_shared_hosting=False,
            hosting_classification=HostingClassification.NOT_APPLICABLE,
            content_trust=ContentTrust.UNKNOWN,
            reason_code="IP_ADDRESS_LITERAL_HOST",
            limitations=[
                "IP literal hosts cannot be classified by shared-hosting domain suffixes offline."
            ],
        )

    ascii_host = normalized_host.ascii_hostname

    # 1. Official provider root hostname (e.g., vercel.com, www.wordpress.com, github.com, aws.amazon.com)
    root_provider = hosting_registry.official_root_map.get(ascii_host)
    if root_provider is not None:
        rec = root_provider.record
        has_ugc = bool(official_domain_result.hosts_user_generated_content)
        trust = (
            ContentTrust.ORGANIZATION_WITH_UGC
            if has_ugc
            else ContentTrust.ORGANIZATION_CONTROLLED
        )
        return HostingAnalysisResult(
            status=AnalysisStatus.VERIFIED,
            is_shared_hosting=False,
            hosting_classification=HostingClassification.OFFICIAL_PROVIDER_ROOT,
            provider_id=rec.provider_id,
            provider_name=rec.provider_name,
            official_platform_domain=rec.official_platform_domain,
            matched_suffix=None,
            hosting_type=rec.hosting_type,
            tenant_identifier=None,
            tenant_domain=None,
            sub_tenant_prefix=None,
            user_controlled_content=False,
            content_trust=trust,
            trust_handling_policy=rec.trust_handling_policy,
            documentation_url=rec.official_documentation_url,
            reason_code="OFFICIAL_SHARED_HOSTING_PROVIDER_ROOT",
            limitations=[
                "Matches the hosting provider's own official root hostname rather than a customer tenant subdomain."
            ],
        )

    # 2. Regex-based regional infrastructure tenant endpoints (e.g. bucket.s3.us-east-1.amazonaws.com)
    for pattern, prov in hosting_registry.regex_entries:
        match = pattern.match(ascii_host)
        if match is not None:
            rec = prov.record
            tenant_id = match.groupdict().get("tenant") or ascii_host.split(".")[0]
            return HostingAnalysisResult(
                status=AnalysisStatus.VERIFIED,
                is_shared_hosting=True,
                hosting_classification=HostingClassification.USER_CONTROLLED_TENANT,
                provider_id=rec.provider_id,
                provider_name=rec.provider_name,
                official_platform_domain=rec.official_platform_domain,
                matched_suffix="s3.<region>.amazonaws.com",
                hosting_type=rec.hosting_type,
                tenant_identifier=tenant_id,
                tenant_domain=ascii_host,
                sub_tenant_prefix=None,
                user_controlled_content=rec.user_controlled_content,
                content_trust=ContentTrust.UNTRUSTED_USER_CONTROLLED,
                trust_handling_policy=rec.trust_handling_policy,
                documentation_url=rec.official_documentation_url,
                reason_code="SHARED_HOSTING_USER_TENANT",
                limitations=[
                    "Identifies multi-tenant hosting context only; does not independently classify the tenant as benign or malicious."
                ],
            )

    # 3. Longest-suffix multi-tenant lookup
    for suffix, prov in hosting_registry.suffix_entries:
        rec = prov.record
        if ascii_host == suffix:
            # Bare hosted suffix (e.g., github.io, pages.dev, blogspot.com)
            return HostingAnalysisResult(
                status=AnalysisStatus.VERIFIED,
                is_shared_hosting=True,
                hosting_classification=HostingClassification.OFFICIAL_PROVIDER_ROOT,
                provider_id=rec.provider_id,
                provider_name=rec.provider_name,
                official_platform_domain=rec.official_platform_domain,
                matched_suffix=suffix,
                hosting_type=rec.hosting_type,
                tenant_identifier=None,
                tenant_domain=None,
                sub_tenant_prefix=None,
                user_controlled_content=False,
                content_trust=ContentTrust.UNKNOWN,
                trust_handling_policy=rec.trust_handling_policy,
                documentation_url=rec.official_documentation_url,
                reason_code="SHARED_HOSTING_PLATFORM_SUFFIX_ROOT",
                limitations=[
                    "Bare multi-tenant hosting suffix without a tenant subdomain label."
                ],
            )

        if ascii_host.endswith(f".{suffix}"):
            tenant_id, tenant_domain, sub_prefix = _extract_tenant_parts(ascii_host, suffix, prov)
            return HostingAnalysisResult(
                status=AnalysisStatus.VERIFIED,
                is_shared_hosting=True,
                hosting_classification=HostingClassification.USER_CONTROLLED_TENANT,
                provider_id=rec.provider_id,
                provider_name=rec.provider_name,
                official_platform_domain=rec.official_platform_domain,
                matched_suffix=suffix,
                hosting_type=rec.hosting_type,
                tenant_identifier=tenant_id,
                tenant_domain=tenant_domain,
                sub_tenant_prefix=sub_prefix,
                user_controlled_content=rec.user_controlled_content,
                content_trust=ContentTrust.UNTRUSTED_USER_CONTROLLED,
                trust_handling_policy=rec.trust_handling_policy,
                documentation_url=rec.official_documentation_url,
                reason_code="SHARED_HOSTING_USER_TENANT",
                limitations=[
                    "Hosting context identifies a user-controlled tenant under a shared platform; "
                    "this neither declares the hosted page legitimate nor confirms it is malicious."
                ],
            )

    # 4. Verified organisation domain (not a third-party shared-hosting tenant)
    if official_domain_result.status == AnalysisStatus.VERIFIED:
        trust = (
            ContentTrust.ORGANIZATION_WITH_UGC
            if official_domain_result.hosts_user_generated_content
            else ContentTrust.ORGANIZATION_CONTROLLED
        )
        return HostingAnalysisResult(
            status=AnalysisStatus.VERIFIED,
            is_shared_hosting=False,
            hosting_classification=HostingClassification.VERIFIED_ORGANIZATION_DOMAIN,
            content_trust=trust,
            reason_code="VERIFIED_ORGANIZATION_DOMAIN_HOSTING",
            limitations=[
                "Hostname belongs to a verified organisation rather than a known multi-tenant "
                "hosting suffix. Verified domain ownership does not rule out user-generated content "
                "or compromised pages."
            ],
        )

    # 5. Unknown or custom domain
    return HostingAnalysisResult(
        status=AnalysisStatus.NOT_VERIFIED,
        is_shared_hosting=False,
        hosting_classification=HostingClassification.UNKNOWN_OR_CUSTOM_DOMAIN,
        content_trust=ContentTrust.UNKNOWN,
        reason_code="UNKNOWN_OR_CUSTOM_DOMAIN",
        limitations=[_CUSTOM_DOMAIN_OFFLINE_LIMITATION],
    )
