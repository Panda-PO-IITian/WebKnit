"""PhishTank exact-URL phishing lookup adapter (Block 8 Section 10.1).

Official references verified 2026-11-20:
    * API Info: https://phishtank.org/api_info.php
    * Terms:    https://phishtank.org/terms.php
    * FAQ:      https://phishtank.org/faq.php

Requirements enforced:
    * Exact URL lookup only via HTTPS POST (no bulk downloads, no submissions).
    * Descriptive User-Agent header and optional backend-only ``app_key``.
    * Explicit handling of HTTP 509 Bandwidth Limit Exceeded and HTTP 429.
    * Preserves ``verified`` and ``valid`` fields separately from ``no_match`` and errors.
    * Describes hits as provider-reported phishing matches, not independent proof.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from urllib.parse import urlencode

from backend.app.security.safe_http_client import SafeHTTPClient
from backend.app.services.live_security.threat_intelligence.base import (
    ThreatIntelProviderAdapter,
)
from backend.app.services.live_security.threat_intelligence.provider_policy import (
    evaluate_provider_record_freshness,
)
from backend.app.services.live_security.threat_intelligence.schemas import (
    ProviderLookupStatus,
    ThreatCategory,
    ThreatIntelProviderRecord,
    ThreatMatchScope,
)
from backend.app.services.live_security.timeout_policy import (
    DEFAULT_LIVE_CHECK_LIMITS,
    LiveCheckLimits,
)

PHISHTANK_ENDPOINT = "https://checkurl.phishtank.com/checkurl/"
PHISHTANK_USER_AGENT = "phishtank/webknit-security-inspector-0.8"


class PhishTankAdapter(ThreatIntelProviderAdapter):
    """Exact-URL PhishTank lookup adapter (disabled by default)."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        api_key: str = "",
        http_client: SafeHTTPClient | None = None,
        limits: LiveCheckLimits = DEFAULT_LIVE_CHECK_LIMITS,
    ) -> None:
        self._enabled = enabled
        self._api_key = api_key.strip()
        self._limits = limits
        self._http = http_client or SafeHTTPClient(
            dns_query_timeout=limits.dns_query_timeout_seconds,
            dns_total_timeout=limits.dns_total_timeout_seconds,
            request_timeout=limits.threat_intel_timeout_seconds,
            max_wire_bytes=limits.provider_max_response_bytes,
            max_decompressed_bytes=limits.provider_max_response_bytes,
        )

    @property
    def provider_id(self) -> str:
        return "phishtank"

    @property
    def provider_name(self) -> str:
        return "PhishTank"

    @property
    def is_enabled(self) -> bool:
        # PhishTank supports optional app_key; enable strictly when WEBKNIT_PHISHTANK_ENABLED=true
        return self._enabled

    @property
    def missing_credentials(self) -> bool:
        return False

    def lookup_url(self, target_url: str) -> ThreatIntelProviderRecord:
        t0 = time.perf_counter()
        checked_at = datetime.now(UTC).isoformat()

        form_fields: dict[str, str] = {"url": target_url, "format": "json"}
        if self._api_key:
            form_fields["app_key"] = self._api_key
        body = urlencode(form_fields).encode("utf-8")

        try:
            resp = self._http.fetch_single_url(
                PHISHTANK_ENDPOINT,
                method="POST",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                    "User-Agent": PHISHTANK_USER_AGENT,
                },
                body=body,
                read_body=True,
                require_https=True,
                timeout=self._limits.threat_intel_timeout_seconds,
                max_wire_bytes=self._limits.provider_max_response_bytes,
                max_decompressed_bytes=self._limits.provider_max_response_bytes,
            )
        except Exception as exc:
            is_timeout = "timeout" in type(exc).__name__.lower()
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="phishing_specific",
                status=ProviderLookupStatus.TIMEOUT if is_timeout else ProviderLookupStatus.UNAVAILABLE,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code="PROVIDER_TIMEOUT" if is_timeout else "PROVIDER_UNAVAILABLE",
                error_message=f"PhishTank lookup failed ({type(exc).__name__}).",
                limitations=["A failed or timed-out provider lookup does not mean the URL is clean."],
            )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if resp.status_code in {429, 509}:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="phishing_specific",
                status=ProviderLookupStatus.RATE_LIMITED,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code=f"PHISHTANK_HTTP_{resp.status_code}",
                error_message="PhishTank rate or bandwidth limit exceeded (HTTP 509/429).",
                limitations=["Rate-limited responses are distinct from no-match results."],
            )

        if resp.status_code in {401, 403}:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="phishing_specific",
                status=ProviderLookupStatus.AUTH_FAILED,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code=f"PHISHTANK_HTTP_{resp.status_code}",
                error_message="PhishTank rejected authentication credentials.",
                limitations=["Authentication errors do not indicate a clean URL."],
            )

        if resp.status_code != 200:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="phishing_specific",
                status=ProviderLookupStatus.ERROR,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code=f"PHISHTANK_HTTP_{resp.status_code}",
                error_message=f"PhishTank returned unexpected HTTP {resp.status_code}.",
            )

        try:
            doc = json.loads(resp.body.decode("utf-8", errors="replace"))
            results = doc.get("results")
            if not isinstance(results, dict):
                raise ValueError("Missing 'results' object")
        except Exception:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="phishing_specific",
                status=ProviderLookupStatus.ERROR,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code="MALFORMED_PROVIDER_RESPONSE",
                error_message="PhishTank returned an unexpected or malformed JSON payload.",
            )

        in_db = bool(results.get("in_database"))
        if not in_db:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="phishing_specific",
                lookup_scope=ThreatMatchScope.EXACT_URL,
                status=ProviderLookupStatus.NO_MATCH,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                cache_ttl_seconds=self._limits.threat_intel_default_ttl_seconds,
                limitations=[
                    "No known match was found in PhishTank's available data; this does not mean the website is safe."
                ],
                attribution_notice="PhishTank community phishing data (provided without accuracy warranty).",
            )

        verified = bool(results.get("verified"))
        valid_phish = results.get("valid")
        verified_at = results.get("verified_at") if isinstance(results.get("verified_at"), str) else None

        # If verified AND explicitly marked invalid (not a phish), treat as NO_MATCH
        if verified and valid_phish is False:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="phishing_specific",
                lookup_scope=ThreatMatchScope.EXACT_URL,
                status=ProviderLookupStatus.NO_MATCH,
                verified=True,
                checked_at_utc=checked_at,
                provider_timestamp_utc=verified_at,
                latency_ms=latency_ms,
                cache_ttl_seconds=self._limits.threat_intel_default_ttl_seconds,
                limitations=[
                    "PhishTank previously reviewed this URL as not an active phish; this does not guarantee future safety."
                ],
                attribution_notice="PhishTank community phishing data.",
            )

        raw_record = ThreatIntelProviderRecord(
            provider_id=self.provider_id,
            provider_name=self.provider_name,
            provider_type="phishing_specific",
            lookup_scope=ThreatMatchScope.EXACT_URL,
            status=ProviderLookupStatus.MATCH if verified else ProviderLookupStatus.UNVERIFIED_MATCH,
            threat_category=ThreatCategory.PHISHING,
            verified=verified,
            fresh=True,
            checked_at_utc=checked_at,
            provider_timestamp_utc=verified_at,
            latency_ms=latency_ms,
            cache_ttl_seconds=self._limits.threat_intel_default_ttl_seconds,
            limitations=[
                "PhishTank reports community-verified phishing submissions without accuracy warranty; matches are provider-reported evidence."
            ],
            attribution_notice="PhishTank community phishing data (https://phishtank.org).",
        )
        return evaluate_provider_record_freshness(raw_record)
