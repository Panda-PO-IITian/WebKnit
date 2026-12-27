"""Pydantic v2 contracts for provider-independent external threat-intelligence adapters."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class ThreatMatchScope(StrEnum):
    """Granularity of a threat-intelligence match."""

    EXACT_URL = "exact_url"
    HOSTNAME = "hostname"
    REGISTRABLE_DOMAIN = "registrable_domain"


class ThreatCategory(StrEnum):
    """Preserves exact provider-reported threat classification (never merges malware into phishing)."""

    PHISHING = "phishing"
    MALWARE_DISTRIBUTION = "malware_distribution"
    SOCIAL_ENGINEERING = "social_engineering"
    UNWANTED_SOFTWARE = "unwanted_software"
    POTENTIALLY_HARMFUL = "potentially_harmful"
    UNKNOWN = "unknown"


class ProviderLookupStatus(StrEnum):
    """Distinct provider lookup outcomes (never conflating errors/timeouts with no-match)."""

    MATCH = "match"
    NO_MATCH = "no_match"
    STALE_MATCH = "stale_match"
    UNVERIFIED_MATCH = "unverified_match"
    RATE_LIMITED = "rate_limited"
    AUTH_FAILED = "auth_failed"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    UNSUPPORTED_LOOKUP = "unsupported_lookup"
    ERROR = "error"


class ThreatIntelProviderRecord(BaseModel):
    """Normalized response returned by a single external threat-intelligence adapter."""

    model_config = ConfigDict(extra="forbid")

    provider_id: str
    provider_name: str
    provider_type: str  # "phishing_specific", "malware_distribution", "multi_threat_commercial"
    lookup_scope: ThreatMatchScope = ThreatMatchScope.EXACT_URL
    status: ProviderLookupStatus
    threat_category: ThreatCategory | None = None
    verified: bool | None = None
    fresh: bool | None = None
    authoritative_eligible: bool = False
    checked_at_utc: str
    provider_timestamp_utc: str | None = None
    expires_at_utc: str | None = None
    cache_ttl_seconds: int = 300
    from_cache: bool = False
    latency_ms: float = 0.0
    error_code: str | None = None
    error_message: str | None = None
    limitations: list[str] = Field(default_factory=list)
    attribution_notice: str | None = None
