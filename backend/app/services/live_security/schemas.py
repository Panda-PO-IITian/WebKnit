"""Pydantic v2 request and structured result schemas for Block 8 live security checks."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class LiveCheckOptions(BaseModel):
    """Explicit opt-in flags for Block 8 live security checks (ALL default to False)."""

    model_config = ConfigDict(extra="forbid")

    dns: bool = False
    rdap: bool = False
    tls: bool = False
    redirect_analysis: bool = False
    live_page_inspection: bool = False
    threat_intelligence: bool = False

    def any_requested(self) -> bool:
        return any(
            (
                self.dns,
                self.rdap,
                self.tls,
                self.redirect_analysis,
                self.live_page_inspection,
                self.threat_intelligence,
            )
        )

    def requested_names(self) -> list[str]:
        names: list[str] = []
        if self.dns:
            names.append("dns")
        if self.rdap:
            names.append("rdap")
        if self.tls:
            names.append("tls")
        if self.redirect_analysis:
            names.append("redirect_analysis")
        if self.live_page_inspection:
            names.append("live_page_inspection")
        if self.threat_intelligence:
            names.append("threat_intelligence")
        return names


class DNSRecordSet(BaseModel):
    """Bounded DNS record values and TTL for a single record type."""

    model_config = ConfigDict(extra="forbid")

    record_type: str
    values: list[str] = Field(default_factory=list)
    ttl_seconds: int | None = None


class DNSCheckResult(BaseModel):
    """Structured DNS intelligence check outcome."""

    model_config = ConfigDict(extra="forbid")

    status: str  # "resolved", "nxdomain", "no_records", "restricted_ip_blocked", "timeout", "unavailable", "not_requested", "error"
    queried_hostname: str | None = None
    records: list[DNSRecordSet] = Field(default_factory=list)
    validated_public_ips: list[str] = Field(default_factory=list)
    restricted_ips_detected: bool = False
    restricted_ip_reasons: list[str] = Field(default_factory=list)
    from_cache: bool = False
    checked_at_utc: str | None = None
    latency_ms: float | None = None
    error_code: str | None = None
    error_message: str | None = None
    limitations: list[str] = Field(default_factory=list)


class DomainAgeCategory(StrEnum):
    """Documented domain-age descriptive categories (never standalone phishing proof)."""

    RECENTLY_REGISTERED = "recently_registered"  # < 30 days
    MODERATELY_NEW = "moderately_new"  # 30–179 days
    ESTABLISHED = "established"  # 180 days – < 2 years
    LONG_ESTABLISHED = "long_established"  # >= 2 years
    UNKNOWN = "unknown_registration_age"


class RDAPCheckResult(BaseModel):
    """Structured RDAP registration metadata without personal registrant PII."""

    model_config = ConfigDict(extra="forbid")

    status: str  # "found", "not_found", "unsupported_tld", "unavailable", "timeout", "rate_limited", "provider_error", "not_applicable", "not_requested"
    queried_domain: str | None = None
    rdap_endpoint_host: str | None = None
    creation_date_utc: str | None = None
    last_updated_utc: str | None = None
    expiration_date_utc: str | None = None
    domain_age_days: int | None = None
    age_category: DomainAgeCategory = DomainAgeCategory.UNKNOWN
    registrar: str | None = None
    registration_statuses: list[str] = Field(default_factory=list)
    nameservers: list[str] = Field(default_factory=list)
    privacy_redacted: bool = False
    from_cache: bool = False
    checked_at_utc: str | None = None
    latency_ms: float | None = None
    error_code: str | None = None
    error_message: str | None = None
    limitations: list[str] = Field(default_factory=list)


class TLSStatus(StrEnum):
    """Canonical Block 8 TLS certificate verification states."""

    VALID = "valid"
    EXPIRED = "expired"
    HOSTNAME_MISMATCH = "hostname_mismatch"
    UNTRUSTED_CHAIN = "untrusted_chain"
    SELF_SIGNED = "self_signed"
    HANDSHAKE_FAILED = "handshake_failed"
    UNAVAILABLE = "unavailable"
    NOT_APPLICABLE = "not_applicable"
    NOT_REQUESTED = "not_requested"


class TLSCheckResult(BaseModel):
    """Structured IP-pinned TLS certificate inspection result."""

    model_config = ConfigDict(extra="forbid")

    status: TLSStatus = TLSStatus.NOT_REQUESTED
    hostname: str | None = None
    pinned_ip: str | None = None
    tls_version: str | None = None
    subject_common_name: str | None = None
    issuer_organization: str | None = None
    issuer_common_name: str | None = None
    subject_alt_names: list[str] = Field(default_factory=list)
    valid_from_utc: str | None = None
    valid_until_utc: str | None = None
    days_remaining: int | None = None
    hostname_matched: bool | None = None
    chain_verified: bool | None = None
    from_cache: bool = False
    checked_at_utc: str | None = None
    latency_ms: float | None = None
    error_code: str | None = None
    error_message: str | None = None
    limitations: list[str] = Field(default_factory=list)


class RedirectHopSummary(BaseModel):
    """Sanitized single hop telemetry inside a manual redirect chain."""

    model_config = ConfigDict(extra="forbid")

    hop_index: int
    source_hostname: str
    source_scheme: str
    status_code: int | None = None
    destination_hostname: str | None = None
    destination_scheme: str | None = None
    crossed_registrable_domain: bool = False
    https_downgrade: bool = False
    blocked: bool = False
    block_reason: str | None = None
    latency_ms: float = 0.0


class RedirectCheckResult(BaseModel):
    """Structured manual redirect-chain analysis outcome."""

    model_config = ConfigDict(extra="forbid")

    status: str  # "completed", "blocked_destination", "loop_detected", "limit_exceeded", "timeout", "unavailable", "not_requested", "error"
    original_hostname: str | None = None
    final_hostname: str | None = None
    final_scheme: str | None = None
    final_status_code: int | None = None
    redirect_count: int = 0
    crossed_registrable_domain: bool = False
    https_downgrade_detected: bool = False
    redirect_loop_detected: bool = False
    redirect_limit_exceeded: bool = False
    blocked_destination: bool = False
    hops: list[RedirectHopSummary] = Field(default_factory=list)
    checked_at_utc: str | None = None
    latency_ms: float | None = None
    error_code: str | None = None
    error_message: str | None = None
    limitations: list[str] = Field(default_factory=list)


class HTMLFormIndicator(BaseModel):
    """Minimal static HTML form metadata (never retains form values or credentials)."""

    model_config = ConfigDict(extra="forbid")

    method: str = "GET"
    has_password_input: bool = False
    hidden_input_count: int = 0
    resolved_action_hostname: str | None = None
    posts_to_external_domain: bool = False
    action_scheme: str | None = None


class HTMLInspectionResult(BaseModel):
    """Structured static-only HTML indicators (raw HTML is discarded immediately)."""

    model_config = ConfigDict(extra="forbid")

    status: str  # "inspected", "non_html_content", "size_limit_exceeded", "blocked_destination", "disabled_by_config", "timeout", "unavailable", "not_requested", "error"
    inspected_hostname: str | None = None
    content_type: str | None = None
    wire_bytes_read: int = 0
    decompressed_bytes: int = 0
    page_title: str | None = None
    form_count: int = 0
    password_input_count: int = 0
    hidden_input_count: int = 0
    external_form_action_count: int = 0
    external_form_hostnames: list[str] = Field(default_factory=list)
    external_iframe_hostnames: list[str] = Field(default_factory=list)
    external_script_hostnames: list[str] = Field(default_factory=list)
    forms: list[HTMLFormIndicator] = Field(default_factory=list)
    raw_html_retained: bool = False
    javascript_executed: bool = False
    external_resources_fetched: bool = False
    checked_at_utc: str | None = None
    latency_ms: float | None = None
    error_code: str | None = None
    error_message: str | None = None
    limitations: list[str] = Field(default_factory=list)


class ThreatIntelSummaryItem(BaseModel):
    """Sanitized summary of one external threat-intelligence provider lookup."""

    model_config = ConfigDict(extra="forbid")

    provider_id: str
    provider_name: str
    status: str  # "match", "no_match", "stale_match", "consent_required", "privacy_skipped_sensitive_url", "disabled", "missing_credentials", "rate_limited", "auth_failed", "timeout", "unavailable", "error"
    match_scope: str | None = None  # "exact_url", "hostname", "registrable_domain"
    threat_category: str | None = None  # "phishing", "malware_distribution", "social_engineering", "unwanted_software"
    verified: bool | None = None
    fresh: bool | None = None
    authoritative_eligible: bool = False
    provider_timestamp_utc: str | None = None
    expires_at_utc: str | None = None
    from_cache: bool = False
    latency_ms: float | None = None
    error_code: str | None = None
    error_message: str | None = None
    limitations: list[str] = Field(default_factory=list)


class ThreatIntelCheckResult(BaseModel):
    """Aggregated external threat-intelligence lookup result and consent telemetry."""

    model_config = ConfigDict(extra="forbid")

    status: str  # "completed", "consent_required", "privacy_skipped_sensitive_url", "no_providers_enabled", "not_requested"
    consent_granted: bool = False
    sensitive_parameters_detected: list[str] = Field(default_factory=list)
    providers_contacted: list[str] = Field(default_factory=list)
    provider_results: list[ThreatIntelSummaryItem] = Field(default_factory=list)
    checked_at_utc: str | None = None
    latency_ms: float | None = None
    notice: str | None = None


class LiveSecurityResultBundle(BaseModel):
    """Top-level optional Block 8 live-security telemetry bundle attached to ``URLScanResponse``."""

    model_config = ConfigDict(extra="forbid")

    active_checks_enabled_in_config: bool = False
    requested_checks: list[str] = Field(default_factory=list)
    executed_checks: list[str] = Field(default_factory=list)
    third_party_url_sharing_consent: bool = False
    external_providers_contacted: list[str] = Field(default_factory=list)
    dns: DNSCheckResult = Field(default_factory=lambda: DNSCheckResult(status="not_requested"))
    rdap: RDAPCheckResult = Field(default_factory=lambda: RDAPCheckResult(status="not_requested"))
    tls: TLSCheckResult = Field(default_factory=lambda: TLSCheckResult(status="not_requested"))
    redirect_analysis: RedirectCheckResult = Field(
        default_factory=lambda: RedirectCheckResult(status="not_requested")
    )
    live_page_inspection: HTMLInspectionResult = Field(
        default_factory=lambda: HTMLInspectionResult(status="not_requested")
    )
    threat_intelligence: ThreatIntelCheckResult = Field(
        default_factory=lambda: ThreatIntelCheckResult(status="not_requested")
    )
    total_live_checks_ms: float = 0.0
