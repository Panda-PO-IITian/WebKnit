"""Pydantic v2 schemas for WebKnit Block 5 Domain Intelligence & Brand Verification.

This module defines strict, versioned data contracts for:
    1. Static verified brand and shared-hosting registries loaded from ``data/registry/``.
    2. Structured offline domain-intelligence evidence responses returned to future
       FastAPI routes (Block 6) and the evidence/explanation engine (Block 7).

Scope boundary:
    These schemas intentionally represent structured *evidence* only. They never
    encode a final phishing verdict, combined risk score, or threat classification.
"""

from __future__ import annotations

import re
from datetime import date
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_BRAND_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_]{1,63}$")


def _validate_dns_hostname(value: str) -> str:
    cleaned = value.strip().lower()
    if not cleaned or "*" in cleaned or "://" in cleaned or "/" in cleaned or " " in cleaned:
        raise ValueError(f"Invalid official hostname (wildcards/schemes/paths prohibited): {value!r}")
    if len(cleaned) > 253 or "." not in cleaned:
        raise ValueError(f"Hostname must be a valid multi-label FQDN <= 253 chars: {value!r}")
    labels = cleaned.split(".")
    for label in labels:
        if not _HOSTNAME_LABEL_RE.match(label):
            raise ValueError(f"Invalid DNS label {label!r} in hostname {value!r}")
    return cleaned


def _validate_https_url(value: str) -> str:
    cleaned = value.strip()
    if not cleaned.startswith("https://") or len(cleaned) <= len("https://"):
        raise ValueError(f"Official/source URL must use https:// scheme: {value!r}")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"URL must not contain whitespace: {value!r}")
    return cleaned


class AnalysisStatus(StrEnum):
    """Canonical contract statuses distinguishing verified, unknown, and error states."""

    VERIFIED = "verified"
    NOT_VERIFIED = "not_verified"
    INCONCLUSIVE = "inconclusive"
    UNAVAILABLE = "unavailable"
    INVALID_INPUT = "invalid_input"
    NOT_APPLICABLE = "not_applicable"


class EvidenceCategory(StrEnum):
    """Distinct domain/brand evidence categories (never final phishing verdicts)."""

    BRAND_EXACT_MATCH = "brand_exact_match"
    BRAND_OFFICIAL_SUBDOMAIN_MATCH = "brand_official_subdomain_match"
    POSSIBLE_BRAND_LOOKALIKE = "possible_brand_lookalike"
    POSSIBLE_BRAND_IMPERSONATION = "possible_brand_impersonation"
    BRAND_MENTION_ONLY = "brand_mention_only"
    NO_VERIFIED_BRAND_MATCH = "no_verified_brand_match"


class VerificationStatus(StrEnum):
    """Lifecycle verification states for registry entries."""

    VERIFIED = "verified"
    PENDING_REVIEW = "pending_review"
    UNVERIFIED = "unverified"
    DEPRECATED = "deprecated"


class MatchPolicy(StrEnum):
    """Permitted hostname matching boundary policy for a verified domain."""

    EXACT_ONLY = "exact_only"
    EXACT_AND_WWW = "exact_and_www"
    EXACT_AND_VERIFIED_SUBDOMAINS = "exact_and_verified_subdomains"


class HostingClassification(StrEnum):
    """Five-way shared-hosting and multi-tenant domain classification."""

    OFFICIAL_PROVIDER_ROOT = "official_provider_root"
    USER_CONTROLLED_TENANT = "user_controlled_tenant"
    VERIFIED_ORGANIZATION_DOMAIN = "verified_organization_domain"
    UNKNOWN_OR_CUSTOM_DOMAIN = "unknown_or_custom_domain"
    NOT_APPLICABLE = "not_applicable"


class ContentTrust(StrEnum):
    """Content-control trust posture for the analyzed hostname."""

    ORGANIZATION_CONTROLLED = "organization_controlled"
    ORGANIZATION_WITH_UGC = "organization_with_ugc"
    UNTRUSTED_USER_CONTROLLED = "untrusted_user_controlled"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


# ---------------------------------------------------------------------------
# Registry Schemas (validated strictly at load time)
# ---------------------------------------------------------------------------


class OfficialDomainRecord(BaseModel):
    """Single primary-source-verified official domain entry."""

    model_config = ConfigDict(extra="forbid")

    hostname: str
    official_url: str
    domain_role: str = Field(min_length=2, max_length=64)
    ownership_scope: str = Field(min_length=10)
    region_scope: str = Field(min_length=2, max_length=32)
    match_policy: MatchPolicy
    source_url: str
    source_title: str = Field(min_length=3)
    verification_notes: str = Field(min_length=10)
    verification_status: VerificationStatus
    verified_at: date
    last_reviewed_at: date

    @field_validator("hostname")
    @classmethod
    def _check_hostname(cls, v: str) -> str:
        return _validate_dns_hostname(v)

    @field_validator("official_url", "source_url")
    @classmethod
    def _check_https(cls, v: str) -> str:
        return _validate_https_url(v)

    @model_validator(mode="after")
    def _check_dates(self) -> OfficialDomainRecord:
        if self.last_reviewed_at < self.verified_at:
            raise ValueError("last_reviewed_at cannot precede verified_at")
        return self


class OrganizationRecord(BaseModel):
    """Verified organisation record with one or more independently verified domains."""

    model_config = ConfigDict(extra="forbid")

    brand_id: str
    display_name: str = Field(min_length=1)
    legal_entity: str = Field(min_length=2)
    category: str = Field(min_length=2)
    region: str = Field(min_length=2)
    aliases: list[str] = Field(min_length=1)
    generic_english_terms: list[str] = Field(default_factory=list)
    hosts_user_generated_content: bool = False
    official_domains: list[OfficialDomainRecord] = Field(min_length=1)

    @field_validator("brand_id")
    @classmethod
    def _check_brand_id(cls, v: str) -> str:
        if not _BRAND_ID_RE.match(v):
            raise ValueError(f"Invalid brand_id format: {v!r}")
        return v

    @field_validator("aliases", "generic_english_terms")
    @classmethod
    def _normalize_aliases(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in values:
            norm = item.strip().lower()
            if not norm:
                raise ValueError("Alias entries must be non-empty")
            if norm not in cleaned:
                cleaned.append(norm)
        return cleaned


class BrandRegistryDocument(BaseModel):
    """Top-level schema for ``data/registry/verified_brands.json``."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str
    registry_name: str
    registry_version: str
    last_updated: date
    verification_policy: str
    organizations: list[OrganizationRecord] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_uniqueness_and_verified_only(self) -> BrandRegistryDocument:
        seen_brand_ids: set[str] = set()
        seen_hostnames: set[str] = set()
        for org in self.organizations:
            if org.brand_id in seen_brand_ids:
                raise ValueError(f"Duplicate brand_id in registry: {org.brand_id!r}")
            seen_brand_ids.add(org.brand_id)
            for domain_rec in org.official_domains:
                if domain_rec.verification_status != VerificationStatus.VERIFIED:
                    raise ValueError(
                        f"Active verified_brands.json contains non-verified domain "
                        f"{domain_rec.hostname!r} with status={domain_rec.verification_status!r}"
                    )
                if domain_rec.hostname in seen_hostnames:
                    raise ValueError(f"Duplicate official hostname in registry: {domain_rec.hostname!r}")
                seen_hostnames.add(domain_rec.hostname)
        return self


class SharedHostingProviderRecord(BaseModel):
    """Single verified shared-hosting / multi-tenant platform entry."""

    model_config = ConfigDict(extra="forbid")

    provider_id: str
    provider_name: str = Field(min_length=2)
    official_platform_domain: str
    official_root_hostnames: list[str] = Field(min_length=1)
    hosted_suffixes: list[str] = Field(min_length=1)
    hosted_regex_patterns: list[str] = Field(default_factory=list)
    root_also_hosts_tenants: bool = False
    official_documentation_url: str
    official_documentation_title: str = Field(min_length=3)
    hosting_type: str = Field(min_length=2)
    tenant_identification_method: str = Field(min_length=3)
    registrable_tenant_boundary: str = Field(min_length=3)
    user_controlled_content: bool = True
    trust_handling_policy: str = Field(min_length=10)
    verified_at: date
    last_reviewed_at: date

    @field_validator("provider_id")
    @classmethod
    def _check_provider_id(cls, v: str) -> str:
        if not _BRAND_ID_RE.match(v):
            raise ValueError(f"Invalid provider_id: {v!r}")
        return v

    @field_validator("official_platform_domain")
    @classmethod
    def _check_platform_domain(cls, v: str) -> str:
        return _validate_dns_hostname(v)

    @field_validator("official_root_hostnames", "hosted_suffixes")
    @classmethod
    def _check_hostname_lists(cls, values: list[str]) -> list[str]:
        return [_validate_dns_hostname(item) for item in values]

    @field_validator("official_documentation_url")
    @classmethod
    def _check_doc_url(cls, v: str) -> str:
        return _validate_https_url(v)


class SharedHostingRegistryDocument(BaseModel):
    """Top-level schema for ``data/registry/shared_hosting_providers.json``."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str
    registry_name: str
    registry_version: str
    last_updated: date
    psl_separation_note: str
    providers: list[SharedHostingProviderRecord] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_unique_providers(self) -> SharedHostingRegistryDocument:
        seen_ids: set[str] = set()
        seen_suffixes: set[str] = set()
        for prov in self.providers:
            if prov.provider_id in seen_ids:
                raise ValueError(f"Duplicate provider_id: {prov.provider_id!r}")
            seen_ids.add(prov.provider_id)
            for suf in prov.hosted_suffixes:
                if suf in seen_suffixes:
                    raise ValueError(f"Duplicate hosted suffix across providers: {suf!r}")
                seen_suffixes.add(suf)
        return self


# ---------------------------------------------------------------------------
# Structured Domain Intelligence Response Schemas
# ---------------------------------------------------------------------------


class DomainAnalysisResult(BaseModel):
    """Extracted and normalized hostname components for a submitted URL."""

    model_config = ConfigDict(extra="forbid")

    original_hostname: str
    cleaned_hostname: str
    ascii_hostname: str
    unicode_hostname: str
    registrable_domain: str
    public_suffix: str
    subdomain: str
    host_type: str
    port: int | None = None
    has_explicit_port: bool = False
    has_userinfo: bool = False
    userinfo: str | None = None
    is_ip: bool = False
    is_valid_host: bool = False
    parse_error: str | None = None


class OfficialDomainResult(BaseModel):
    """Official verified-organisation hostname match outcome (never implies page safety)."""

    model_config = ConfigDict(extra="forbid")

    status: AnalysisStatus
    evidence_category: EvidenceCategory
    brand_id: str | None = None
    display_name: str | None = None
    category: str | None = None
    matched_domain: str | None = None
    domain_role: str | None = None
    match_type: str | None = None
    match_policy: MatchPolicy | None = None
    source_url: str | None = None
    verified_at: str | None = None
    hosts_user_generated_content: bool | None = None
    verified_domain_does_not_imply_page_safety: bool = True
    ownership_scope: str | None = None
    reason_code: str
    explanation: str


class BrandImpersonationCandidate(BaseModel):
    """Structured possible impersonation or lookalike finding on the hostname."""

    model_config = ConfigDict(extra="forbid")

    brand_id: str
    display_name: str
    evidence_category: EvidenceCategory
    matched_hostname_label: str
    target_brand_token: str
    official_reference_domain: str
    reason_code: str
    edit_distance: int | None = None
    normalized_similarity: float | None = Field(default=None, ge=0.0, le=1.0)
    detail: str


class BrandMentionEvidence(BaseModel):
    """Structured brand mention categorized strictly by URL component location."""

    model_config = ConfigDict(extra="forbid")

    brand_id: str
    display_name: str
    location: str  # "hostname", "path", "query", "userinfo"
    matched_token: str
    reason_code: str
    triggers_impersonation: bool = False
    detail: str


class BrandAnalysisResult(BaseModel):
    """Aggregated brand impersonation, lookalike, and mention analysis."""

    model_config = ConfigDict(extra="forbid")

    status: AnalysisStatus
    evidence_category: EvidenceCategory
    possible_impersonations: list[BrandImpersonationCandidate] = Field(default_factory=list)
    possible_lookalikes: list[BrandImpersonationCandidate] = Field(default_factory=list)
    brand_mentions: list[BrandMentionEvidence] = Field(default_factory=list)
    summary_reason_codes: list[str] = Field(default_factory=list)


class ConfusableMatchEvidence(BaseModel):
    """UTS #39 confusable comparison result against a verified brand label."""

    model_config = ConfigDict(extra="forbid")

    brand_id: str
    display_name: str
    official_domain: str
    hostname_label_unicode: str
    hostname_label_ascii: str
    target_label: str
    reason_code: str
    detail: str


class IdnAnalysisResult(BaseModel):
    """Internationalised Domain Name, Punycode, script, and UTS #39 confusable analysis."""

    model_config = ConfigDict(extra="forbid")

    status: AnalysisStatus
    original_hostname: str
    ascii_hostname: str
    unicode_hostname: str
    is_idn: bool = False
    is_punycode: bool = False
    has_normalization_inconsistency: bool = False
    scripts_detected: list[str] = Field(default_factory=list)
    label_scripts: dict[str, list[str]] = Field(default_factory=dict)
    has_mixed_scripts: bool = False
    is_confusable_with_verified_brand: bool = False
    possible_confusables: list[ConfusableMatchEvidence] = Field(default_factory=list)
    idna_error: str | None = None
    unicode_version: str
    limitations: list[str] = Field(default_factory=list)


class HostingAnalysisResult(BaseModel):
    """Multi-tenant and shared-hosting infrastructure classification."""

    model_config = ConfigDict(extra="forbid")

    status: AnalysisStatus
    is_shared_hosting: bool = False
    hosting_classification: HostingClassification
    provider_id: str | None = None
    provider_name: str | None = None
    official_platform_domain: str | None = None
    matched_suffix: str | None = None
    hosting_type: str | None = None
    tenant_identifier: str | None = None
    tenant_domain: str | None = None
    sub_tenant_prefix: str | None = None
    user_controlled_content: bool | None = None
    content_trust: ContentTrust
    trust_handling_policy: str | None = None
    documentation_url: str | None = None
    reason_code: str
    limitations: list[str] = Field(default_factory=list)


class EvidenceItem(BaseModel):
    """Normalized atomic evidence record consumable by Block 7 explanation synthesis."""

    model_config = ConfigDict(extra="forbid")

    component: str
    evidence_category: EvidenceCategory
    reason_code: str
    status: AnalysisStatus
    detail: str
    matched_brand_id: str | None = None
    matched_label: str | None = None
    source_url: str | None = None


class AnalysisMetadata(BaseModel):
    """Provenance and runtime versioning metadata for deterministic reproducibility."""

    model_config = ConfigDict(extra="forbid")

    registry_version: str
    shared_hosting_registry_version: str
    analyzer_version: str
    unicode_version: str
    idna_library_version: str
    psl_library_version: str
    offline_only: bool = True
    contains_final_verdict: bool = False


class DomainIntelligenceResponse(BaseModel):
    """Complete, strictly validated Block 5 offline domain-intelligence response."""

    model_config = ConfigDict(extra="forbid")

    input_url: str
    normalized_url: str
    analysis_status: AnalysisStatus
    primary_evidence_category: EvidenceCategory
    domain_analysis: DomainAnalysisResult
    official_domain: OfficialDomainResult
    brand_analysis: BrandAnalysisResult
    idn_analysis: IdnAnalysisResult
    hosting_analysis: HostingAnalysisResult
    evidence: list[EvidenceItem] = Field(default_factory=list)
    metadata: AnalysisMetadata
