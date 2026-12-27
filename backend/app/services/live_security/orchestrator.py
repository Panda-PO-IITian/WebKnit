"""Consent-gated, concurrency-bounded live security orchestrator for Block 8.

Guarantees:
    * Executes ZERO network calls when ``live_checks.any_requested()`` is False.
    * Enforces backend enablement switches (``enable_active_checks``,
      ``enable_html_inspection``, ``threat_intel_enabled``) independently of
      request flags.
    * Bounds concurrent outbound tasks to ``limits.max_concurrent_checks_per_request``
      (default 2) with an overall timeout budget.
    * Converts every executed/disabled/consent-blocked check into structured
      ``LiveSecurityResultBundle`` telemetry + Block 7/8 ``NormalizedEvidenceItem``
      records for ``risk_policy_v2``.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from backend.app.core.config import Settings
from backend.app.security.safe_http_client import SafeHTTPClient
from backend.app.services.explanation_engine.evidence_models import NormalizedEvidenceItem
from backend.app.services.live_security.cache import BoundedTTLCache
from backend.app.services.live_security.dns_service import DNSIntelligenceService
from backend.app.services.live_security.html_inspection_service import SafeHTMLInspectionService
from backend.app.services.live_security.rdap_service import RDAPIntelligenceService
from backend.app.services.live_security.redirect_service import RedirectAnalysisService
from backend.app.services.live_security.schemas import (
    DNSCheckResult,
    HTMLInspectionResult,
    LiveCheckOptions,
    LiveSecurityResultBundle,
    RDAPCheckResult,
    RedirectCheckResult,
    ThreatIntelCheckResult,
    TLSCheckResult,
    TLSStatus,
)
from backend.app.services.live_security.threat_intelligence import (
    GoogleWebRiskAdapter,
    PhishTankAdapter,
    ThreatIntelligenceService,
    URLhausAdapter,
)
from backend.app.services.live_security.timeout_policy import LiveCheckLimits
from backend.app.services.live_security.tls_service import TLSIntelligenceService


def build_limits_from_settings(settings: Settings) -> LiveCheckLimits:
    """Build immutable ``LiveCheckLimits`` from centralized Pydantic Settings."""
    return LiveCheckLimits(
        dns_query_timeout_seconds=settings.dns_query_timeout_seconds,
        dns_total_timeout_seconds=settings.dns_total_timeout_seconds,
        rdap_timeout_seconds=settings.rdap_timeout_seconds,
        tls_timeout_seconds=settings.tls_timeout_seconds,
        http_request_timeout_seconds=settings.http_request_timeout_seconds,
        threat_intel_timeout_seconds=settings.threat_intel_timeout_seconds,
        overall_live_scan_timeout_seconds=settings.scan_timeout_seconds,
        max_redirects=settings.max_redirects,
        html_max_wire_bytes=settings.html_max_wire_bytes,
        html_max_decompressed_bytes=settings.html_max_decompressed_bytes,
        live_batch_max_urls=settings.live_max_batch_size,
        max_concurrent_checks_per_request=settings.live_check_concurrency,
    )


class LiveSecurityOrchestrator:
    """Coordinates opt-in, SSRF-safe Block 8 live security checks with bounded concurrency."""

    def __init__(
        self,
        *,
        settings: Settings,
        dns_service: DNSIntelligenceService | None = None,
        rdap_service: RDAPIntelligenceService | None = None,
        tls_service: TLSIntelligenceService | None = None,
        redirect_service: RedirectAnalysisService | None = None,
        html_service: SafeHTMLInspectionService | None = None,
        threat_intel_service: ThreatIntelligenceService | None = None,
        http_client: SafeHTTPClient | None = None,
    ) -> None:
        self._settings = settings
        self._limits = build_limits_from_settings(settings)
        self._cache = BoundedTTLCache(max_entries=self._limits.cache_max_entries)

        shared_http = http_client or SafeHTTPClient(
            dns_query_timeout=self._limits.dns_query_timeout_seconds,
            dns_total_timeout=self._limits.dns_total_timeout_seconds,
            request_timeout=self._limits.http_request_timeout_seconds,
            max_redirects=self._limits.max_redirects,
            max_wire_bytes=self._limits.html_max_wire_bytes,
            max_decompressed_bytes=self._limits.html_max_decompressed_bytes,
        )

        self._dns = dns_service or DNSIntelligenceService(
            limits=self._limits, cache=self._cache
        )
        self._rdap = rdap_service or RDAPIntelligenceService(
            http_client=shared_http, limits=self._limits, cache=self._cache
        )
        self._tls = tls_service or TLSIntelligenceService(
            limits=self._limits, cache=self._cache
        )
        self._redirect = redirect_service or RedirectAnalysisService(
            http_client=shared_http, limits=self._limits
        )
        self._html = html_service or SafeHTMLInspectionService(
            http_client=shared_http, limits=self._limits
        )

        if threat_intel_service is not None:
            self._threat_intel = threat_intel_service
        else:
            adapters = [
                PhishTankAdapter(
                    enabled=settings.phishtank_enabled,
                    api_key=settings.phishtank_api_key,
                    http_client=shared_http,
                    limits=self._limits,
                ),
                URLhausAdapter(
                    enabled=settings.urlhaus_enabled,
                    auth_key=settings.urlhaus_auth_key,
                    http_client=shared_http,
                    limits=self._limits,
                ),
                GoogleWebRiskAdapter(
                    enabled=settings.google_webrisk_enabled,
                    api_key=settings.google_webrisk_api_key,
                    http_client=shared_http,
                    limits=self._limits,
                ),
            ]
            if settings.cloudflare_security_enabled:
                from .threat_intelligence.cloudflare import CloudflareSecurityAdapter

                adapters.append(CloudflareSecurityAdapter(shared_http, self._limits))
            self._threat_intel = ThreatIntelligenceService(
                enabled=settings.threat_intel_enabled,
                adapters=adapters,
                limits=self._limits,
                cache=self._cache,
            )

    @property
    def limits(self) -> LiveCheckLimits:
        return self._limits

    @property
    def cache(self) -> BoundedTTLCache:
        return self._cache

    def run_requested_checks(
        self,
        raw_url: str,
        *,
        options: LiveCheckOptions,
        third_party_url_sharing_consent: bool = False,
    ) -> tuple[LiveSecurityResultBundle, list[NormalizedEvidenceItem]]:
        """Execute ONLY explicitly requested & config-enabled live checks under strict bounds."""
        t0 = time.perf_counter()
        requested = options.requested_names()
        if not requested:
            return (
                LiveSecurityResultBundle(
                    active_checks_enabled_in_config=self._settings.enable_active_checks or self._settings.enable_domain_lookups,
                    requested_checks=[],
                    executed_checks=[],
                    third_party_url_sharing_consent=third_party_url_sharing_consent,
                ),
                [],
            )

        checked_at = datetime.now(UTC).isoformat()
        dns_res = DNSCheckResult(status="not_requested")
        rdap_res = RDAPCheckResult(status="not_requested")
        tls_res = TLSCheckResult(status=TLSStatus.NOT_REQUESTED)
        redirect_res = RedirectCheckResult(status="not_requested")
        html_res = HTMLInspectionResult(status="not_requested")
        ti_res = ThreatIntelCheckResult(status="not_requested")

        executed: list[str] = []
        extra_evidence: list[NormalizedEvidenceItem] = []

        # Helper to record honest disabled-by-config state when backend forbids active checks
        active_allowed = self._settings.enable_active_checks
        domain_allowed = active_allowed or self._settings.enable_domain_lookups
        html_allowed = active_allowed and self._settings.enable_html_inspection

        tasks: dict[str, object] = {}
        with ThreadPoolExecutor(
            max_workers=self._limits.max_concurrent_checks_per_request,
            thread_name_prefix="webknit-live",
        ) as pool:
            if options.dns:
                if domain_allowed:
                    tasks["dns"] = pool.submit(self._dns.check_url, raw_url)
                else:
                    dns_res = DNSCheckResult(
                        status="unavailable",
                        checked_at_utc=checked_at,
                        error_code="ACTIVE_CHECKS_DISABLED",
                        error_message="Live DNS checks are disabled in backend configuration.",
                    )

            if options.rdap:
                if domain_allowed:
                    tasks["rdap"] = pool.submit(self._rdap.check_url, raw_url)
                else:
                    rdap_res = RDAPCheckResult(
                        status="unavailable",
                        checked_at_utc=checked_at,
                        error_code="ACTIVE_CHECKS_DISABLED",
                        error_message="Live RDAP checks are disabled in backend configuration.",
                    )

            if options.tls:
                if active_allowed:
                    tasks["tls"] = pool.submit(self._tls.check_url, raw_url)
                else:
                    tls_res = TLSCheckResult(
                        status=TLSStatus.UNAVAILABLE,
                        checked_at_utc=checked_at,
                        error_code="ACTIVE_CHECKS_DISABLED",
                        error_message="Live TLS checks are disabled in backend configuration.",
                    )

            # Reuse a single SSRF-safe pinned HTTP fetch if both HTML and redirects are requested
            if options.live_page_inspection:
                if html_allowed:
                    tasks["html"] = pool.submit(self._html.inspect_url, raw_url)
                else:
                    html_res = HTMLInspectionResult(
                        status="disabled_by_config",
                        checked_at_utc=checked_at,
                        error_code="HTML_INSPECTION_DISABLED",
                        error_message="Live HTML inspection is disabled in backend configuration.",
                    )
                    if options.redirect_analysis and active_allowed:
                        tasks["redirect"] = pool.submit(self._redirect.check_url, raw_url)
            elif options.redirect_analysis:
                if active_allowed:
                    tasks["redirect"] = pool.submit(self._redirect.check_url, raw_url)
                else:
                    redirect_res = RedirectCheckResult(
                        status="unavailable",
                        checked_at_utc=checked_at,
                        error_code="ACTIVE_CHECKS_DISABLED",
                        error_message="Live redirect analysis is disabled in backend configuration.",
                    )

            if options.threat_intelligence:
                tasks["threat_intelligence"] = pool.submit(
                    self._threat_intel.check_url,
                    raw_url,
                    third_party_url_sharing_consent=third_party_url_sharing_consent,
                )

            # Collect results respecting overall scan timeout
            deadline = time.monotonic() + self._limits.overall_live_scan_timeout_seconds
            for name, fut in tasks.items():
                rem = max(0.05, deadline - time.monotonic())
                try:
                    val = fut.result(timeout=rem)  # type: ignore[attr-defined]
                except Exception as exc:
                    if name == "dns":
                        dns_res = DNSCheckResult(
                            status="timeout",
                            checked_at_utc=checked_at,
                            error_code="DNS_TIMEOUT",
                            error_message=f"DNS check timed out ({type(exc).__name__}).",
                        )
                    elif name == "rdap":
                        rdap_res = RDAPCheckResult(
                            status="timeout",
                            checked_at_utc=checked_at,
                            error_code="RDAP_TIMEOUT",
                            error_message=f"RDAP check timed out ({type(exc).__name__}).",
                        )
                    elif name == "tls":
                        tls_res = TLSCheckResult(
                            status=TLSStatus.HANDSHAKE_FAILED,
                            checked_at_utc=checked_at,
                            error_code="TLS_TIMEOUT",
                            error_message=f"TLS check timed out ({type(exc).__name__}).",
                        )
                    elif name == "redirect":
                        redirect_res = RedirectCheckResult(
                            status="timeout",
                            checked_at_utc=checked_at,
                            error_code="REDIRECT_TIMEOUT",
                            error_message=f"Redirect check timed out ({type(exc).__name__}).",
                        )
                    elif name == "html":
                        html_res = HTMLInspectionResult(
                            status="timeout",
                            checked_at_utc=checked_at,
                            error_code="HTML_TIMEOUT",
                            error_message=f"HTML inspection timed out ({type(exc).__name__}).",
                        )
                    elif name == "threat_intelligence":
                        ti_res = ThreatIntelCheckResult(
                            status="no_providers_enabled",
                            consent_granted=third_party_url_sharing_consent,
                            checked_at_utc=checked_at,
                            notice=f"Threat intelligence check failed ({type(exc).__name__}).",
                        )
                    continue

                if name == "dns":
                    dns_res = val
                    executed.append("dns")
                elif name == "rdap":
                    rdap_res = val
                    executed.append("rdap")
                elif name == "tls":
                    tls_res = val
                    executed.append("tls")
                elif name == "redirect":
                    redirect_res = val
                    executed.append("redirect_analysis")
                elif name == "html":
                    html_res, chain = val
                    executed.append("live_page_inspection")
                    if options.redirect_analysis:
                        redirect_res = RedirectAnalysisService.from_chain_result(chain)
                        executed.append("redirect_analysis")
                elif name == "threat_intelligence":
                    ti_res = val
                    if ti_res.status == "completed":
                        executed.append("threat_intelligence")

        # Convert completed/unavailable/blocked results into Block 7/8 NormalizedEvidenceItem records
        for maybe_item in (
            DNSIntelligenceService.to_evidence_item(dns_res),
            RDAPIntelligenceService.to_evidence_item(rdap_res),
            TLSIntelligenceService.to_evidence_item(tls_res),
            RedirectAnalysisService.to_evidence_item(redirect_res),
            SafeHTMLInspectionService.to_evidence_item(html_res),
        ):
            if maybe_item is not None:
                extra_evidence.append(maybe_item)

        extra_evidence.extend(ThreatIntelligenceService.to_evidence_items(ti_res))

        total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        bundle = LiveSecurityResultBundle(
            active_checks_enabled_in_config=domain_allowed,
            requested_checks=requested,
            executed_checks=executed,
            third_party_url_sharing_consent=third_party_url_sharing_consent,
            external_providers_contacted=list(ti_res.providers_contacted),
            dns=dns_res,
            rdap=rdap_res,
            tls=tls_res,
            redirect_analysis=redirect_res,
            live_page_inspection=html_res,
            threat_intelligence=ti_res,
            total_live_checks_ms=total_ms,
        )
        return (bundle, extra_evidence)
