"""Google Cloud Web Risk Lookup API v1 adapter (Block 8 Section 10.3).

Official references verified 2026-11-20:
    * https://docs.cloud.google.com/web-risk/docs/overview
    * https://developers.google.com/safe-browsing/terms

Requirements enforced:
    * Uses the currently supported Google Cloud Web Risk API v1
      (``https://webrisk.googleapis.com/v1/uris:search``) rather than obsolete
      Safe Browsing v4 or non-commercial Safe Browsing APIs.
    * Passes backend API key via ``X-Goog-Api-Key`` header (never in URL logs).
    * Preserves exact provider-reported threat types (``SOCIAL_ENGINEERING``,
      ``MALWARE``, ``UNWANTED_SOFTWARE``) and strictly obeys ``expireTime``.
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

WEBRISK_SEARCH_ENDPOINT = "https://webrisk.googleapis.com/v1/uris:search"
_WEBRISK_THREAT_TYPES: tuple[str, ...] = (
    "SOCIAL_ENGINEERING",
    "MALWARE",
    "UNWANTED_SOFTWARE",
)


def _map_webrisk_threat_type(threat_types: list[str]) -> ThreatCategory:
    upper = {t.upper() for t in threat_types}
    if "SOCIAL_ENGINEERING" in upper:
        return ThreatCategory.SOCIAL_ENGINEERING
    if "MALWARE" in upper:
        return ThreatCategory.MALWARE_DISTRIBUTION
    if "UNWANTED_SOFTWARE" in upper:
        return ThreatCategory.UNWANTED_SOFTWARE
    return ThreatCategory.POTENTIALLY_HARMFUL


class GoogleWebRiskAdapter(ThreatIntelProviderAdapter):
    """Commercial-eligible Google Cloud Web Risk v1 exact-URI lookup adapter (disabled by default)."""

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
        return "google_webrisk"

    @property
    def provider_name(self) -> str:
        return "Google Cloud Web Risk"

    @property
    def is_enabled(self) -> bool:
        return self._enabled and bool(self._api_key)

    @property
    def missing_credentials(self) -> bool:
        return self._enabled and not bool(self._api_key)

    def lookup_url(self, target_url: str) -> ThreatIntelProviderRecord:
        t0 = time.perf_counter()
        checked_at = datetime.now(UTC).isoformat()

        if not self._api_key:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="multi_threat_commercial",
                status=ProviderLookupStatus.AUTH_FAILED,
                checked_at_utc=checked_at,
                error_code="MISSING_API_KEY",
                error_message="Google Web Risk API key is not configured.",
            )

        query_pairs = [("uri", target_url)] + [("threatTypes", tt) for tt in _WEBRISK_THREAT_TYPES]
        lookup_url = f"{WEBRISK_SEARCH_ENDPOINT}?{urlencode(query_pairs)}"

        try:
            resp = self._http.fetch_single_url(
                lookup_url,
                method="GET",
                headers={
                    "Accept": "application/json",
                    "X-Goog-Api-Key": self._api_key,
                },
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
                provider_type="multi_threat_commercial",
                status=ProviderLookupStatus.TIMEOUT if is_timeout else ProviderLookupStatus.UNAVAILABLE,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code="PROVIDER_TIMEOUT" if is_timeout else "PROVIDER_UNAVAILABLE",
                error_message=f"Google Web Risk lookup failed ({type(exc).__name__}).",
                limitations=["A failed Web Risk lookup does not mean the URL is clean."],
            )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if resp.status_code == 429:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="multi_threat_commercial",
                status=ProviderLookupStatus.RATE_LIMITED,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code="WEBRISK_HTTP_429",
                error_message="Google Web Risk quota or rate limit exceeded.",
            )

        if resp.status_code in {401, 403}:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="multi_threat_commercial",
                status=ProviderLookupStatus.AUTH_FAILED,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code=f"WEBRISK_HTTP_{resp.status_code}",
                error_message="Google Web Risk rejected API credentials or project permissions.",
            )

        if resp.status_code != 200:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="multi_threat_commercial",
                status=ProviderLookupStatus.ERROR,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code=f"WEBRISK_HTTP_{resp.status_code}",
                error_message=f"Google Web Risk returned unexpected HTTP {resp.status_code}.",
            )

        try:
            doc = json.loads(resp.body.decode("utf-8", errors="replace"))
            if not isinstance(doc, dict):
                raise ValueError("Expected JSON object")
        except Exception:
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="multi_threat_commercial",
                status=ProviderLookupStatus.ERROR,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code="MALFORMED_PROVIDER_RESPONSE",
                error_message="Google Web Risk returned malformed JSON.",
            )

        threat_obj = doc.get("threat")
        if not isinstance(threat_obj, dict) or not threat_obj.get("threatTypes"):
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id,
                provider_name=self.provider_name,
                provider_type="multi_threat_commercial",
                lookup_scope=ThreatMatchScope.EXACT_URL,
                status=ProviderLookupStatus.NO_MATCH,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                cache_ttl_seconds=self._limits.threat_intel_default_ttl_seconds,
                limitations=[
                    "No known match was found in Google Cloud Web Risk; newly created threats may not yet be listed."
                ],
                attribution_notice="Threat intelligence lookup powered by Google Cloud Web Risk.",
            )

        threat_types = [str(t) for t in threat_obj.get("threatTypes", [])]
        expire_raw = (
            str(threat_obj.get("expireTime")) if threat_obj.get("expireTime") else None
        )
        ttl_secs = self._limits.threat_intel_default_ttl_seconds
        if expire_raw:
            try:
                exp_dt = datetime.fromisoformat(expire_raw.replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=UTC)
                remaining = int((exp_dt - datetime.now(UTC)).total_seconds())
                ttl_secs = max(0, min(self._limits.threat_intel_max_ttl_seconds, remaining))
            except ValueError:
                ttl_secs = self._limits.threat_intel_default_ttl_seconds

        raw_record = ThreatIntelProviderRecord(
            provider_id=self.provider_id,
            provider_name=self.provider_name,
            provider_type="multi_threat_commercial",
            lookup_scope=ThreatMatchScope.EXACT_URL,
            status=ProviderLookupStatus.MATCH,
            threat_category=_map_webrisk_threat_type(threat_types),
            verified=True,
            fresh=True,
            checked_at_utc=checked_at,
            provider_timestamp_utc=checked_at,
            expires_at_utc=expire_raw,
            cache_ttl_seconds=ttl_secs,
            latency_ms=latency_ms,
            limitations=[
                "Google Cloud Web Risk listings are subject to upstream expiry and occasional false positives."
            ],
            attribution_notice="Threat intelligence match reported by Google Cloud Web Risk.",
        )
        return evaluate_provider_record_freshness(raw_record)
