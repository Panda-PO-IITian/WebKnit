"""Safe, read-only runtime capability schemas for ``GET /api/v1/capabilities``."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class LiveCheckCapabilityItem(BaseModel):
    """Availability and consent requirements for one opt-in live security check."""

    model_config = ConfigDict(extra="forbid")

    check_name: str
    display_name: str
    enabled_in_config: bool
    available: bool
    requires_active_network: bool = True
    requires_third_party_consent: bool = False
    unavailable_reason: str | None = None


class ThreatIntelProviderCapability(BaseModel):
    """Safe configuration availability for one external threat-intelligence provider."""

    model_config = ConfigDict(extra="forbid")

    provider_id: str
    provider_name: str
    threat_categories: list[str] = Field(default_factory=list)
    adapter_implemented: bool
    enabled_in_config: bool
    credentials_configured: bool
    available: bool
    status_note: str


class CapabilitiesResponse(BaseModel):
    """Read-only public capability contract exposing zero secrets, paths, or internal config."""

    model_config = ConfigDict(extra="forbid")

    application_name: str
    api_version: str
    app_version: str
    policy_version: str
    explanation_generator_version: str
    offline_default: bool = True
    active_checks_enabled: bool
    html_inspection_enabled: bool
    threat_intel_enabled: bool
    max_url_length: int
    max_batch_size_offline: int
    max_batch_size_live: int
    live_checks: list[LiveCheckCapabilityItem]
    threat_intel_providers: list[ThreatIntelProviderCapability]
