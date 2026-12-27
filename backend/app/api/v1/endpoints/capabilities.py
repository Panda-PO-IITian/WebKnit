"""Read-only capability discovery endpoint for WebKnit's frontend UI."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from backend.app.core.lifespan import AppRuntimeContainer
from backend.app.dependencies.services import get_runtime_container
from backend.app.schemas.capabilities import (
    CapabilitiesResponse,
    LiveCheckCapabilityItem,
    ThreatIntelProviderCapability,
)

router = APIRouter(tags=["Capabilities"])


@router.get(
    "/capabilities",
    response_model=CapabilitiesResponse,
    summary="Read-only runtime scanning capabilities and opt-in live check availability",
    description=(
        "Reports which opt-in live security checks and external threat-intelligence providers "
        "are currently enabled and configured on this WebKnit backend instance, along with "
        "consent requirements and batch limits. Never exposes secrets, API keys, or file paths."
    ),
)
def get_capabilities(
    container: Annotated[AppRuntimeContainer, Depends(get_runtime_container)],
) -> CapabilitiesResponse:
    s = container.settings
    active_ok = bool(s.enable_active_checks)
    domain_ok = active_ok or s.enable_domain_lookups
    html_ok = active_ok and bool(s.enable_html_inspection)
    ti_enabled = bool(s.threat_intel_enabled)

    pt_creds = bool(s.phishtank_api_key.strip())
    pt_avail = ti_enabled and bool(s.phishtank_enabled)

    uh_creds = bool(s.urlhaus_auth_key.strip())
    uh_avail = ti_enabled and bool(s.urlhaus_enabled) and uh_creds

    wr_creds = bool(s.google_webrisk_api_key.strip())
    wr_avail = ti_enabled and bool(s.google_webrisk_enabled) and wr_creds

    providers = [
        ThreatIntelProviderCapability(
            provider_id="phishtank",
            provider_name="PhishTank",
            threat_categories=["phishing"],
            adapter_implemented=True,
            enabled_in_config=ti_enabled and bool(s.phishtank_enabled),
            credentials_configured=pt_creds,
            available=pt_avail,
            status_note=(
                "Enabled for consent-gated phishing lookups."
                if pt_avail
                else "Disabled in backend configuration."
            ),
        ),
        ThreatIntelProviderCapability(
            provider_id="urlhaus",
            provider_name="URLhaus (abuse.ch)",
            threat_categories=["malware_distribution"],
            adapter_implemented=True,
            enabled_in_config=ti_enabled and bool(s.urlhaus_enabled),
            credentials_configured=uh_creds,
            available=uh_avail,
            status_note=(
                "Enabled for consent-gated malware distribution lookups."
                if uh_avail
                else (
                    "Enabled in configuration, but required Auth-Key credentials are not configured."
                    if (ti_enabled and s.urlhaus_enabled and not uh_creds)
                    else "Disabled in backend configuration."
                )
            ),
        ),
        ThreatIntelProviderCapability(
            provider_id="google_webrisk",
            provider_name="Google Cloud Web Risk",
            threat_categories=["social_engineering", "malware", "unwanted_software"],
            adapter_implemented=True,
            enabled_in_config=ti_enabled and bool(s.google_webrisk_enabled),
            credentials_configured=wr_creds,
            available=wr_avail,
            status_note=(
                "Enabled for consent-gated Web Risk lookups."
                if wr_avail
                else (
                    "Enabled in configuration, but required API credentials are not configured."
                    if (ti_enabled and s.google_webrisk_enabled and not wr_creds)
                    else "Disabled in backend configuration."
                )
            ),
        ),
        ThreatIntelProviderCapability(
            provider_id="openphish",
            provider_name="OpenPhish",
            threat_categories=["phishing"],
            adapter_implemented=False,
            enabled_in_config=False,
            credentials_configured=False,
            available=False,
            status_note="Disabled by policy (commercial or authorized feed license required).",
        ),
    ]

    if s.cloudflare_security_enabled:
        providers.append(ThreatIntelProviderCapability(
            provider_id="cloudflare_security", provider_name="Cloudflare Security DNS",
            threat_categories=["phishing", "malware_distribution"], adapter_implemented=True,
            enabled_in_config=ti_enabled, credentials_configured=False, available=ti_enabled,
            status_note="Checks hostname reputation only. No API key required.",
        ))

    any_ti_provider_avail = any(p.available for p in providers)
    ti_unavailable_reason: str | None = None
    if not ti_enabled:
        ti_unavailable_reason = "External threat-intelligence lookups are disabled on this server."
    elif not any_ti_provider_avail:
        ti_unavailable_reason = (
            "No external threat-intelligence provider is currently enabled with valid credentials."
        )

    live_checks = [
        LiveCheckCapabilityItem(
            check_name="dns",
            display_name="DNS analysis",
            enabled_in_config=domain_ok,
            available=domain_ok,
            requires_active_network=True,
            requires_third_party_consent=False,
            unavailable_reason=(
                None if domain_ok else "Live network checks are disabled on this server."
            ),
        ),
        LiveCheckCapabilityItem(
            check_name="rdap",
            display_name="Domain registration (RDAP)",
            enabled_in_config=domain_ok,
            available=domain_ok,
            requires_active_network=True,
            requires_third_party_consent=False,
            unavailable_reason=(
                None if domain_ok else "Live network checks are disabled on this server."
            ),
        ),
        LiveCheckCapabilityItem(
            check_name="tls",
            display_name="TLS certificate",
            enabled_in_config=active_ok,
            available=active_ok,
            requires_active_network=True,
            requires_third_party_consent=False,
            unavailable_reason=(
                None if active_ok else "Live network checks are disabled on this server."
            ),
        ),
        LiveCheckCapabilityItem(
            check_name="redirect_analysis",
            display_name="Redirect analysis",
            enabled_in_config=active_ok,
            available=active_ok,
            requires_active_network=True,
            requires_third_party_consent=False,
            unavailable_reason=(
                None if active_ok else "Live network checks are disabled on this server."
            ),
        ),
        LiveCheckCapabilityItem(
            check_name="live_page_inspection",
            display_name="Live page inspection",
            enabled_in_config=html_ok,
            available=html_ok,
            requires_active_network=True,
            requires_third_party_consent=False,
            unavailable_reason=(
                None if html_ok else "Live HTML inspection is disabled on this server."
            ),
        ),
        LiveCheckCapabilityItem(
            check_name="threat_intelligence",
            display_name="Threat-intelligence lookup",
            enabled_in_config=ti_enabled,
            available=any_ti_provider_avail,
            requires_active_network=True,
            requires_third_party_consent=True,
            unavailable_reason=ti_unavailable_reason,
        ),
    ]

    return CapabilitiesResponse(
        application_name=s.app_name,
        api_version=s.api_version,
        app_version=s.app_version,
        policy_version=container.explanation_engine.policy_version,
        explanation_generator_version=container.explanation_engine.explanation_version,
        offline_default=True,
        active_checks_enabled=domain_ok,
        html_inspection_enabled=html_ok,
        threat_intel_enabled=ti_enabled,
        max_url_length=s.max_url_length,
        max_batch_size_offline=s.max_batch_size,
        max_batch_size_live=0 if s.env == "production" else min(s.max_batch_size, s.live_max_batch_size),
        live_checks=live_checks,
        threat_intel_providers=providers,
    )
