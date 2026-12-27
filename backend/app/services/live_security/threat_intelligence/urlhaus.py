"""URLhaus (abuse.ch) exact-URL malware lookup adapter (Block 8 Section 10.2).

Official reference verified 2026-11-20:
    * https://urlhaus.abuse.ch/api/

Requirements enforced:
    * Read-only exact-URL lookup ONLY via ``https://urlhaus-api.abuse.ch/v1/url/``
      (NEVER submits user URLs, NEVER bulk-downloads feeds).
    * Requires backend-only ``Auth-Key`` header (``WEBKNIT_URLHAUS_AUTH_KEY``).
    * Strictly preserves ``ThreatCategory.MALWARE_DISTRIBUTION`` — NEVER rewrites
      a URLhaus malware hit as a phishing match!
    * Marks ``url_status != "online"`` (e.g., offline historical entries) as stale.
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

URLHAUS_LOOKUP_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"


def _parse_urlhaus_date(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip().replace(" UTC", "+00:00").replace(" ", "T")
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.isoformat()
    except ValueError:
        return None


class URLhausAdapter(ThreatIntelProviderAdapter):
    """Exact-URL URLhaus malware-distribution lookup adapter (disabled by default)."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        auth_key: str = "",
        http_client: SafeHTTPClient | None = None,
        limits: LiveCheckLimits = DEFAULT_LIVE_CHECK_LIMITS,
    ) -> None:
        self._enabled = enabled
        self._auth_key = auth_key.strip()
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
        return "urlhaus"

    @property
    def provider_name(self) -> str:
        return "URLhaus (abuse.ch)"

    @property
    def is_enabled(self) -> bool:
        return self._enabled and bool(self._auth_key)

    @property
    def missing_credentials(self) -> bool:
        return self._enabled and not bool(self._auth_key)

    def lookup_url(self, target_url: str) -> ThreatIntelProviderRecord:
        t0 = time.perf_counter()
        checked_at = datetime.now(UTC).isoformat()

        if not self._auth_key:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="malware_distribution",
                status=ProviderLookupStatus.AUTH_FAILED,
                checked_at_utc=checked_at,
                error_code="MISSING_AUTH_KEY",
                error_message="URLhaus Auth-Key is not configured.",
            )

        body = urlencode({"url": target_url}).encode("utf-8")
        try:
            resp = self._http.fetch_single_url(
                URLHAUS_LOOKUP_ENDPOINT,
                method="POST",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                    "Auth-Key": self._auth_key,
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
                provider_type="malware_distribution",
                status=ProviderLookupStatus.TIMEOUT if is_timeout else ProviderLookupStatus.UNAVAILABLE,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code="PROVIDER_TIMEOUT" if is_timeout else "PROVIDER_UNAVAILABLE",
                error_message=f"URLhaus lookup failed ({type(exc).__name__}).",
                limitations=["A failed URLhaus lookup does not mean the URL is clean."],
            )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if resp.status_code == 429:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="malware_distribution",
                status=ProviderLookupStatus.RATE_LIMITED,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code="URLHAUS_HTTP_429",
                error_message="URLhaus fair-use rate limit exceeded.",
            )

        if resp.status_code in {401, 403}:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="malware_distribution",
                status=ProviderLookupStatus.AUTH_FAILED,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code=f"URLHAUS_HTTP_{resp.status_code}",
                error_message="URLhaus rejected Auth-Key authentication.",
            )

        if resp.status_code != 200:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="malware_distribution",
                status=ProviderLookupStatus.ERROR,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code=f"URLHAUS_HTTP_{resp.status_code}",
                error_message=f"URLhaus returned unexpected HTTP {resp.status_code}.",
            )

        try:
            doc = json.loads(resp.body.decode("utf-8", errors="replace"))
            q_status = str(doc.get("query_status", "")).lower()
            if not q_status:
                raise ValueError("Missing query_status")
        except Exception:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="malware_distribution",
                status=ProviderLookupStatus.ERROR,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code="MALFORMED_PROVIDER_RESPONSE",
                error_message="URLhaus returned an unexpected or malformed JSON payload.",
            )

        if q_status == "no_results":
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="malware_distribution",
                lookup_scope=ThreatMatchScope.EXACT_URL,
                status=ProviderLookupStatus.NO_MATCH,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                cache_ttl_seconds=self._limits.threat_intel_default_ttl_seconds,
                limitations=[
                    "No known match was found in URLhaus (malware-focused database); this does not mean the URL is safe or free of phishing."
                ],
                attribution_notice="URLhaus by abuse.ch (https://urlhaus.abuse.ch).",
            )

        if q_status == "invalid_url":
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="malware_distribution",
                status=ProviderLookupStatus.UNSUPPORTED_LOOKUP,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code="URLHAUS_INVALID_URL",
                error_message="URLhaus declined lookup due to unsupported URL format.",
            )

        if q_status != "ok":
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="malware_distribution",
                status=ProviderLookupStatus.ERROR,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code=f"URLHAUS_STATUS_{q_status.upper()}",
                error_message=f"URLhaus returned query_status '{q_status}'.",
            )

        url_status = str(doc.get("url_status", "")).lower()
        is_online = url_status == "online"
        date_added = _parse_urlhaus_date(doc.get("date_added"))

        raw_record = ThreatIntelProviderRecord(
            provider_id=self.provider_id,
            provider_name=self.provider_name,
            provider_type="malware_distribution",
            lookup_scope=ThreatMatchScope.EXACT_URL,
            status=ProviderLookupStatus.MATCH if is_online else ProviderLookupStatus.STALE_MATCH,
            # Strictly malware_distribution — NEVER rewritten into phishing!
            threat_category=ThreatCategory.MALWARE_DISTRIBUTION,
            verified=True,
            fresh=is_online,
            checked_at_utc=checked_at,
            provider_timestamp_utc=date_added,
            latency_ms=latency_ms,
            cache_ttl_seconds=self._limits.threat_intel_default_ttl_seconds,
            limitations=[
                "URLhaus tracks malware distribution URLs rather than general phishing pages.",
                *(
                    []
                    if is_online
                    else ["URLhaus marks this malware entry as offline/historical rather than actively online."]
                ),
            ],
            attribution_notice="URLhaus by abuse.ch (https://urlhaus.abuse.ch).",
        )
        return evaluate_provider_record_freshness(raw_record)
