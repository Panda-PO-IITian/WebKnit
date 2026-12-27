"""Central timeout, response-size, batch-bound, and concurrency policy for live security checks."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LiveCheckLimits:
    """Centralized, immutable resource guardrails matching Block 8 Section 15."""

    dns_query_timeout_seconds: float = 2.0
    dns_total_timeout_seconds: float = 4.0
    rdap_timeout_seconds: float = 4.0
    tls_timeout_seconds: float = 3.0
    http_request_timeout_seconds: float = 4.0
    threat_intel_timeout_seconds: float = 4.0
    overall_live_scan_timeout_seconds: float = 10.0

    max_redirects: int = 5
    html_max_wire_bytes: int = 512 * 1024  # 512 KiB
    html_max_decompressed_bytes: int = 1024 * 1024  # 1 MiB
    rdap_max_response_bytes: int = 256 * 1024  # 256 KiB
    provider_max_response_bytes: int = 128 * 1024  # 128 KiB

    live_batch_max_urls: int = 5
    max_concurrent_checks_per_request: int = 2

    # Bounded in-memory cache TTL ceilings (seconds)
    dns_max_cache_ttl_seconds: int = 300
    rdap_cache_ttl_seconds: int = 3600
    tls_cache_ttl_seconds: int = 900
    redirect_cache_ttl_seconds: int = 300
    threat_intel_default_ttl_seconds: int = 300
    threat_intel_max_ttl_seconds: int = 1800
    cache_max_entries: int = 512


DEFAULT_LIVE_CHECK_LIMITS = LiveCheckLimits()
