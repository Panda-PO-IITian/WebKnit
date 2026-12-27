"""SSRF-aware DNS intelligence service using ``dnspython`` with TTL-bounded caching.

Security & accuracy guarantees:
    * Queries strictly absolute FQDNs (trailing dot, ``search=[]``) so OS search
      suffixes never resolve internal hostnames.
    * Validates every returned A and AAAA address through
      ``ip_address_validator.validate_ip_set_all_public``.
    * Limits TXT record payload size and total record counts so bloated DNS
      responses cannot exhaust memory.
    * Distinguishes resolved records, NXDOMAIN, no records, restricted IP
      detection, timeouts, and resolver errors.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime

import dns.exception
import dns.name
import dns.resolver

from backend.app.security.destination_policy import (
    DestinationPolicyError,
    validate_active_destination,
)
from backend.app.security.ip_address_validator import validate_ip_set_all_public
from backend.app.services.explanation_engine.evidence_models import (
    EvidenceDirection,
    EvidenceScope,
    EvidenceSourceType,
    EvidenceStatus,
    NormalizedEvidenceItem,
)
from backend.app.services.live_security.cache import BoundedTTLCache, hash_cache_key
from backend.app.services.live_security.schemas import DNSCheckResult, DNSRecordSet
from backend.app.services.live_security.timeout_policy import (
    DEFAULT_LIVE_CHECK_LIMITS,
    LiveCheckLimits,
)

DNS_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA")
MAX_VALUES_PER_TYPE = 10
MAX_TXT_VALUE_LEN = 256

# Injectable low-level record lookup for deterministic tests:
# (hostname, rdtype, timeout) -> tuple[list[str], int | None]
# Raising dns.resolver.NXDOMAIN, NoAnswer, Timeout, or DNSException behaves identically to dnspython.
DNSRecordQueryFn = Callable[[str, str, float], tuple[list[str], int | None]]


def _default_dnspython_query(
    hostname: str,
    rdtype: str,
    timeout: float,
) -> tuple[list[str], int | None]:
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = timeout
    resolver.lifetime = timeout
    resolver.search = []
    fqdn = dns.name.from_text(hostname.rstrip(".") + ".")
    answer = resolver.resolve(fqdn, rdtype, lifetime=timeout, search=False)
    ttl = int(answer.rrset.ttl) if answer.rrset is not None else None
    values: list[str] = []
    for rdata in list(answer)[:MAX_VALUES_PER_TYPE]:
        text = rdata.to_text()
        if rdtype == "TXT" and len(text) > MAX_TXT_VALUE_LEN:
            text = text[:MAX_TXT_VALUE_LEN] + "..."
        values.append(text)
    return (values, ttl)


class DNSIntelligenceService:
    """Bounded, TTL-cached DNS record lookup service compatible with Block 7/8 evidence."""

    def __init__(
        self,
        *,
        limits: LiveCheckLimits = DEFAULT_LIVE_CHECK_LIMITS,
        cache: BoundedTTLCache | None = None,
        record_query_fn: DNSRecordQueryFn | None = None,
    ) -> None:
        self._limits = limits
        self._cache = cache or BoundedTTLCache(max_entries=limits.cache_max_entries)
        self._query_fn = record_query_fn or _default_dnspython_query

    def check_url(self, raw_url: str) -> DNSCheckResult:
        """Perform bounded DNS inspection for the hostname of ``raw_url``."""
        t0 = time.perf_counter()
        checked_at = datetime.now(UTC).isoformat()

        try:
            target = validate_active_destination(raw_url)
        except DestinationPolicyError as exc:
            return DNSCheckResult(
                status="restricted_ip_blocked"
                if exc.reason_code
                in {"RESTRICTED_IP_DESTINATION", "RESTRICTED_HOSTNAME", "RESTRICTED_OR_AMBIGUOUS_IP"}
                else "error",
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code=exc.reason_code,
                error_message=exc.message,
                limitations=["Destination failed SSRF destination policy prior to DNS lookup."],
            )

        if target.is_ip_literal:
            return DNSCheckResult(
                status="resolved",
                queried_hostname=target.hostname,
                validated_public_ips=[target.hostname],
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                limitations=[
                    "Target uses a public IP literal directly rather than a DNS domain name."
                ],
            )

        cache_key = hash_cache_key("dns", target.hostname)
        cached = self._cache.get(cache_key)
        if isinstance(cached, DNSCheckResult):
            return cached.model_copy(
                update={
                    "from_cache": True,
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }
            )

        deadline = time.monotonic() + self._limits.dns_total_timeout_seconds
        record_sets: list[DNSRecordSet] = []
        raw_ips: list[str] = []
        min_ttl: int | None = None
        saw_nxdomain = False
        saw_timeout = False
        last_error: str | None = None

        for rdtype in DNS_RECORD_TYPES:
            remaining = deadline - time.monotonic()
            if remaining <= 0.05:
                saw_timeout = True
                break
            q_timeout = min(self._limits.dns_query_timeout_seconds, remaining)
            try:
                vals, ttl = self._query_fn(target.hostname, rdtype, q_timeout)
                if vals:
                    record_sets.append(
                        DNSRecordSet(
                            record_type=rdtype,
                            values=vals[:MAX_VALUES_PER_TYPE],
                            ttl_seconds=ttl,
                        )
                    )
                    if rdtype in {"A", "AAAA"}:
                        raw_ips.extend(vals)
                    if ttl is not None and ttl > 0:
                        min_ttl = ttl if min_ttl is None else min(min_ttl, ttl)
            except dns.resolver.NXDOMAIN:
                saw_nxdomain = True
                break
            except dns.resolver.NoAnswer:
                continue
            except dns.exception.Timeout:
                saw_timeout = True
                continue
            except Exception as exc:
                last_error = type(exc).__name__
                continue

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        # Validate every resolved A/AAAA IP address against SSRF policy
        valid_public, rejected = validate_ip_set_all_public(raw_ips)
        if rejected:
            reasons = sorted({r.block_reason or "restricted_ip" for r in rejected})
            return DNSCheckResult(
                status="restricted_ip_blocked",
                queried_hostname=target.hostname,
                records=record_sets,
                validated_public_ips=[],
                restricted_ips_detected=True,
                restricted_ip_reasons=reasons,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code="MIXED_RESTRICTED_DNS_ANSWERS" if valid_public else "RESTRICTED_DNS_ANSWER",
                error_message=(
                    f"DNS returned restricted/non-public IP address(es): {', '.join(reasons)}. "
                    "Active connections to this destination are blocked."
                ),
                limitations=[
                    "Private or restricted DNS resolution blocks active fetching to prevent SSRF; "
                    "it does not independently prove phishing."
                ],
            )

        if saw_nxdomain and not record_sets:
            result = DNSCheckResult(
                status="nxdomain",
                queried_hostname=target.hostname,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code="DNS_NXDOMAIN",
                error_message="Domain name does not currently exist in DNS (NXDOMAIN).",
                limitations=[
                    "An NXDOMAIN response does not automatically mean a website is malicious."
                ],
            )
            self._cache.set(cache_key, result, ttl_seconds=60)
            return result

        if record_sets:
            result = DNSCheckResult(
                status="resolved",
                queried_hostname=target.hostname,
                records=record_sets,
                validated_public_ips=valid_public,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                limitations=[
                    "Valid DNS records confirm current name resolution only and do not prove a site is legitimate.",
                    "Missing MX, TXT, or CAA records are normal for many legitimate domains.",
                ],
            )
            ttl_cache = min(
                self._limits.dns_max_cache_ttl_seconds,
                max(30, min_ttl if min_ttl is not None else 60),
            )
            self._cache.set(cache_key, result, ttl_seconds=ttl_cache)
            return result

        if saw_timeout:
            return DNSCheckResult(
                status="timeout",
                queried_hostname=target.hostname,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code="DNS_TIMEOUT",
                error_message="DNS lookup timed out before records could be retrieved.",
                limitations=["A DNS timeout is distinct from NXDOMAIN or a clean resolution."],
            )

        if last_error:
            return DNSCheckResult(
                status="error",
                queried_hostname=target.hostname,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code="DNS_ERROR",
                error_message=f"DNS resolution failed ({last_error}).",
                limitations=["A DNS resolver error provides no reassuring or concerning evidence."],
            )

        return DNSCheckResult(
            status="no_records",
            queried_hostname=target.hostname,
            checked_at_utc=checked_at,
            latency_ms=latency_ms,
            limitations=["Absence of A/AAAA records does not independently prove maliciousness."],
        )

    @staticmethod
    def to_evidence_item(result: DNSCheckResult) -> NormalizedEvidenceItem | None:
        """Convert ``DNSCheckResult`` into a Block 7/8 ``NormalizedEvidenceItem``."""
        if result.status == "not_requested":
            return None
        ts = result.checked_at_utc or datetime.now(UTC).isoformat()

        if result.status == "resolved":
            rec_types = [r.record_type for r in result.records]
            return NormalizedEvidenceItem(
                evidence_id="ev_live_dns_01",
                source=EvidenceSourceType.DNS,
                category="dns_resolution",
                reason_code="DNS_RECORDS_RESOLVED",
                status=EvidenceStatus.POSITIVE,
                direction=EvidenceDirection.NEUTRAL,
                strength=None,
                scope=EvidenceScope.HOSTNAME,
                freshness="cached_valid" if result.from_cache else "fresh",
                description=(
                    f"Live DNS lookup resolved public records ({', '.join(rec_types) or 'IP'}) "
                    f"for '{result.queried_hostname}'."
                ),
                details={
                    "queried_hostname": result.queried_hostname,
                    "record_types": rec_types,
                    "public_ip_count": len(result.validated_public_ips),
                },
                timestamp_utc=ts,
                source_version="dns_service_v1",
                limitations=list(result.limitations),
                privacy_notes=["Hostname was queried via DNS resolution."],
            )

        if result.status == "restricted_ip_blocked":
            return NormalizedEvidenceItem(
                evidence_id="ev_live_dns_01",
                source=EvidenceSourceType.DNS,
                category="ssrf_protection",
                reason_code="DNS_RESTRICTED_IP_BLOCKED",
                status=EvidenceStatus.INCONCLUSIVE,
                direction=EvidenceDirection.NEUTRAL,
                strength=None,
                scope=EvidenceScope.HOSTNAME,
                freshness="fresh",
                description=(
                    "DNS resolved to a private or restricted network address, so WebKnit "
                    "blocked active connections to protect internal networks."
                ),
                details={"reasons": result.restricted_ip_reasons},
                timestamp_utc=ts,
                source_version="dns_service_v1",
                limitations=list(result.limitations),
            )

        if result.status == "nxdomain":
            return NormalizedEvidenceItem(
                evidence_id="ev_live_dns_01",
                source=EvidenceSourceType.DNS,
                category="dns_resolution",
                reason_code="DNS_NXDOMAIN",
                status=EvidenceStatus.NEGATIVE,
                direction=EvidenceDirection.NEUTRAL,
                strength=None,
                scope=EvidenceScope.HOSTNAME,
                freshness="cached_valid" if result.from_cache else "fresh",
                description=f"DNS reported that '{result.queried_hostname}' does not currently exist (NXDOMAIN).",
                details={"queried_hostname": result.queried_hostname},
                timestamp_utc=ts,
                source_version="dns_service_v1",
                limitations=list(result.limitations),
            )

        if result.status == "timeout":
            return NormalizedEvidenceItem(
                evidence_id="ev_live_dns_01",
                source=EvidenceSourceType.DNS,
                category="dns_resolution",
                reason_code="DNS_TIMEOUT",
                status=EvidenceStatus.UNAVAILABLE,
                direction=EvidenceDirection.UNKNOWN,
                strength=None,
                scope=EvidenceScope.HOSTNAME,
                freshness="unknown",
                description="DNS lookup timed out before records could be retrieved.",
                details={"error_code": result.error_code},
                timestamp_utc=ts,
                source_version="dns_service_v1",
                limitations=list(result.limitations),
            )

        code = "DNS_NO_RECORDS" if result.status == "no_records" else "DNS_ERROR"
        status_enum = (
            EvidenceStatus.INCONCLUSIVE if result.status == "no_records" else EvidenceStatus.ERROR
        )
        return NormalizedEvidenceItem(
            evidence_id="ev_live_dns_01",
            source=EvidenceSourceType.DNS,
            category="dns_resolution",
            reason_code=code,
            status=status_enum,
            direction=EvidenceDirection.UNKNOWN,
            strength=None,
            scope=EvidenceScope.HOSTNAME,
            freshness="unknown",
            description=result.error_message or "DNS lookup did not return usable records.",
            details={"error_code": result.error_code},
            timestamp_utc=ts,
            source_version="dns_service_v1",
            limitations=list(result.limitations),
        )
