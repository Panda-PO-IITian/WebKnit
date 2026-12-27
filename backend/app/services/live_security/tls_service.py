"""IP-pinned, strictly verified TLS certificate inspection service (Block 8 Section 7).

Security guarantees:
    * Validates destination via ``validate_active_destination`` and pins strictly
      to a validated public IP via ``resolve_and_pin_destination`` (TCP port 443).
    * Connects raw TCP directly to ``(pinned_ip, 443)`` (zero connect-time DNS).
    * Preserves ``original_hostname`` for TLS SNI and full ``ssl.CERT_REQUIRED`` +
      ``check_hostname=True`` verification using ``certifi`` root CAs.
    * NEVER disables verification to obtain a "valid" handshake! Specific
      ``ssl.SSLCertVerificationError`` codes (expired, hostname mismatch,
      self-signed, untrusted chain) are classified faithfully and reported as
      distinct TLS statuses.
"""

from __future__ import annotations

import socket
import ssl
import time
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

from backend.app.security.destination_policy import (
    DestinationPolicyError,
    validate_active_destination,
)
from backend.app.security.dns_safety import (
    AddressResolverFn,
    DNSResolutionError,
    PinnedDestination,
    RestrictedDestinationError,
    resolve_and_pin_destination,
)
from backend.app.security.pinned_transport import create_verified_ssl_context
from backend.app.services.explanation_engine.evidence_models import (
    EvidenceDirection,
    EvidenceScope,
    EvidenceSourceType,
    EvidenceStatus,
    EvidenceStrength,
    NormalizedEvidenceItem,
)
from backend.app.services.live_security.cache import BoundedTTLCache, hash_cache_key
from backend.app.services.live_security.schemas import TLSCheckResult, TLSStatus
from backend.app.services.live_security.timeout_policy import (
    DEFAULT_LIVE_CHECK_LIMITS,
    LiveCheckLimits,
)

# Injectable handshake function for deterministic unit tests:
# (pinned_destination, timeout_seconds) -> tuple[str | None, dict[str, Any] | None]
# Raising ssl.SSLCertVerificationError, ssl.SSLError, TimeoutError, or OSError behaves identically to live TLS.
TLSHandshakeFn = Callable[[PinnedDestination, float], tuple[str | None, dict[str, Any] | None]]


def _parse_ssl_time(raw: str | None) -> datetime | None:
    if not raw:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    try:
        dt = parsedate_to_datetime(raw)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except Exception:
        return None


def _extract_rdn_field(rdn_tuples: Any, key: str) -> str | None:
    if not isinstance(rdn_tuples, (tuple, list)):
        return None
    for rdn in rdn_tuples:
        if not isinstance(rdn, (tuple, list)):
            continue
        for item in rdn:
            if isinstance(item, (tuple, list)) and len(item) >= 2 and item[0] == key:
                return str(item[1])
    return None


def _classify_cert_verification_error(exc: ssl.SSLCertVerificationError) -> tuple[TLSStatus, str]:
    """Map OpenSSL/Python verify_code and verify_message into canonical Block 8 TLSStatus."""
    verify_code = getattr(exc, "verify_code", None)
    msg = (getattr(exc, "verify_message", None) or str(exc)).lower()

    # OpenSSL verify codes: 10 = expired, 18 = self-signed leaf, 19 = self-signed in chain,
    # 62 = hostname mismatch, 64 = IP mismatch
    if verify_code in {62, 64} or "hostname mismatch" in msg or "ip address mismatch" in msg or "doesn't match" in msg:
        return (TLSStatus.HOSTNAME_MISMATCH, "Certificate does not match the requested hostname.")
    if verify_code == 10 or "expired" in msg:
        return (TLSStatus.EXPIRED, "TLS certificate has expired.")
    if verify_code in {18, 19} or "self-signed" in msg or "self signed" in msg:
        return (TLSStatus.SELF_SIGNED, "TLS certificate is self-signed and not trusted by public CAs.")
    return (TLSStatus.UNTRUSTED_CHAIN, "TLS certificate chain could not be verified against trusted CAs.")


def _default_pinned_tls_handshake(
    pinned: PinnedDestination,
    timeout: float,
) -> tuple[str | None, dict[str, Any] | None]:
    """Connect raw TCP strictly to ``(pinned_ip, 443)`` and verify TLS using ``original_hostname``."""
    ctx = create_verified_ssl_context()
    raw_sock = socket.socket(pinned.ip_family, socket.SOCK_STREAM)
    raw_sock.settimeout(timeout)
    try:
        addr: tuple[object, ...] = (
            (pinned.pinned_ip, 443, 0, 0)
            if pinned.ip_family == socket.AF_INET6
            else (pinned.pinned_ip, 443)
        )
        raw_sock.connect(addr)  # type: ignore[arg-type]
        with ctx.wrap_socket(raw_sock, server_hostname=pinned.target.hostname) as tls_sock:
            return (tls_sock.version(), tls_sock.getpeercert())
    finally:
        raw_sock.close()


class TLSIntelligenceService:
    """IP-pinned, verified TLS certificate analyzer with bounded caching."""

    def __init__(
        self,
        *,
        limits: LiveCheckLimits = DEFAULT_LIVE_CHECK_LIMITS,
        cache: BoundedTTLCache | None = None,
        address_resolver: AddressResolverFn | None = None,
        handshake_fn: TLSHandshakeFn | None = None,
    ) -> None:
        self._limits = limits
        self._cache = cache or BoundedTTLCache(max_entries=limits.cache_max_entries)
        self._address_resolver = address_resolver
        self._handshake_fn = handshake_fn or _default_pinned_tls_handshake

    def check_url(self, raw_url: str) -> TLSCheckResult:
        """Inspect TLS certificate validity for an HTTPS destination using a pinned public IP."""
        t0 = time.perf_counter()
        checked_at = datetime.now(UTC).isoformat()

        try:
            target = validate_active_destination(raw_url)
        except DestinationPolicyError as exc:
            return TLSCheckResult(
                status=TLSStatus.UNAVAILABLE,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code=exc.reason_code,
                error_message=exc.message,
                limitations=["Destination failed SSRF destination policy prior to TLS handshake."],
            )

        if target.scheme != "https":
            return TLSCheckResult(
                status=TLSStatus.NOT_APPLICABLE,
                hostname=target.hostname,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                limitations=[
                    "Submitted URL uses plain HTTP rather than HTTPS; TLS certificate verification is not applicable."
                ],
            )

        cache_key = hash_cache_key("tls", target.hostname)
        cached = self._cache.get(cache_key)
        if isinstance(cached, TLSCheckResult):
            return cached.model_copy(
                update={
                    "from_cache": True,
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }
            )

        try:
            pinned = resolve_and_pin_destination(
                target,
                query_timeout=self._limits.dns_query_timeout_seconds,
                total_lifetime=self._limits.dns_total_timeout_seconds,
                address_resolver=self._address_resolver,
            )
        except RestrictedDestinationError as exc:
            return TLSCheckResult(
                status=TLSStatus.UNAVAILABLE,
                hostname=target.hostname,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code=exc.reason_code,
                error_message=exc.message,
                limitations=["TLS handshake blocked because DNS resolved to a restricted IP."],
            )
        except DNSResolutionError as exc:
            return TLSCheckResult(
                status=TLSStatus.UNAVAILABLE,
                hostname=target.hostname,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code=exc.reason_code,
                error_message=exc.message,
            )

        try:
            tls_version, cert = self._handshake_fn(pinned, self._limits.tls_timeout_seconds)
        except ssl.SSLCertVerificationError as exc:
            tls_status, msg = _classify_cert_verification_error(exc)
            result = TLSCheckResult(
                status=tls_status,
                hostname=target.hostname,
                pinned_ip=pinned.pinned_ip,
                hostname_matched=(tls_status != TLSStatus.HOSTNAME_MISMATCH),
                chain_verified=False,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code=str(tls_status).upper(),
                error_message=msg,
                limitations=[
                    "Certificate validation errors are concerning technical signals, though they do not independently confirm phishing."
                ],
            )
            self._cache.set(cache_key, result, ttl_seconds=300)
            return result
        except TimeoutError:
            return TLSCheckResult(
                status=TLSStatus.HANDSHAKE_FAILED,
                hostname=target.hostname,
                pinned_ip=pinned.pinned_ip,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code="TLS_TIMEOUT",
                error_message="TLS connection timed out.",
                limitations=["A TLS timeout may reflect a server outage or network error rather than malicious intent."],
            )
        except (ssl.SSLError, OSError) as exc:
            return TLSCheckResult(
                status=TLSStatus.HANDSHAKE_FAILED,
                hostname=target.hostname,
                pinned_ip=pinned.pinned_ip,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code="TLS_HANDSHAKE_FAILED",
                error_message=f"TLS handshake could not be completed ({type(exc).__name__}).",
                limitations=["A failed TLS handshake may indicate a misconfigured or unreachable server."],
            )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        cert_dict = cert or {}
        valid_from = _parse_ssl_time(cert_dict.get("notBefore"))
        valid_until = _parse_ssl_time(cert_dict.get("notAfter"))
        days_remaining = (
            (valid_until - datetime.now(UTC)).days if valid_until is not None else None
        )
        sans = [
            str(val)
            for typ, val in (cert_dict.get("subjectAltName") or ())
            if typ in {"DNS", "IP Address"}
        ][:20]

        result = TLSCheckResult(
            status=TLSStatus.VALID,
            hostname=target.hostname,
            pinned_ip=pinned.pinned_ip,
            tls_version=tls_version,
            subject_common_name=_extract_rdn_field(cert_dict.get("subject"), "commonName"),
            issuer_organization=_extract_rdn_field(cert_dict.get("issuer"), "organizationName"),
            issuer_common_name=_extract_rdn_field(cert_dict.get("issuer"), "commonName"),
            subject_alt_names=sans,
            valid_from_utc=valid_from.isoformat() if valid_from else None,
            valid_until_utc=valid_until.isoformat() if valid_until else None,
            days_remaining=days_remaining,
            hostname_matched=True,
            chain_verified=True,
            checked_at_utc=checked_at,
            latency_ms=latency_ms,
            limitations=[
                "A valid TLS certificate encrypts the connection and verifies domain control, but it does NOT prove a website is legitimate or safe—many phishing sites use valid HTTPS certificates."
            ],
        )
        self._cache.set(cache_key, result, ttl_seconds=self._limits.tls_cache_ttl_seconds)
        return result

    @staticmethod
    def to_evidence_item(result: TLSCheckResult) -> NormalizedEvidenceItem | None:
        """Convert ``TLSCheckResult`` into a Block 7/8 ``NormalizedEvidenceItem``."""
        if result.status == TLSStatus.NOT_REQUESTED:
            return None
        ts = result.checked_at_utc or datetime.now(UTC).isoformat()

        if result.status == TLSStatus.VALID:
            return NormalizedEvidenceItem(
                evidence_id="ev_live_tls_01",
                source=EvidenceSourceType.TLS,
                category="tls_certificate",
                reason_code="TLS_CERTIFICATE_VALID",
                status=EvidenceStatus.POSITIVE,
                direction=EvidenceDirection.REASSURING,
                strength=EvidenceStrength.LOW,
                scope=EvidenceScope.HOSTNAME,
                freshness="cached_valid" if result.from_cache else "fresh",
                description=(
                    f"The server presented a valid TLS certificate matching '{result.hostname}' "
                    f"(issued by {result.issuer_organization or result.issuer_common_name or 'a trusted CA'})."
                ),
                details={
                    "hostname": result.hostname,
                    "tls_version": result.tls_version,
                    "issuer": result.issuer_organization or result.issuer_common_name,
                    "days_remaining": result.days_remaining,
                },
                timestamp_utc=ts,
                source_version="tls_service_v1",
                limitations=list(result.limitations),
            )

        concerning_map = {
            TLSStatus.EXPIRED: ("TLS_CERTIFICATE_EXPIRED", EvidenceStrength.MODERATE),
            TLSStatus.HOSTNAME_MISMATCH: ("TLS_HOSTNAME_MISMATCH", EvidenceStrength.MODERATE),
            TLSStatus.SELF_SIGNED: ("TLS_SELF_SIGNED", EvidenceStrength.MODERATE),
            TLSStatus.UNTRUSTED_CHAIN: ("TLS_UNTRUSTED_CHAIN", EvidenceStrength.MODERATE),
        }
        if result.status in concerning_map:
            code, strength = concerning_map[result.status]
            return NormalizedEvidenceItem(
                evidence_id="ev_live_tls_01",
                source=EvidenceSourceType.TLS,
                category="tls_certificate",
                reason_code=code,
                status=EvidenceStatus.POSITIVE,
                direction=EvidenceDirection.CONCERNING,
                strength=strength,
                scope=EvidenceScope.HOSTNAME,
                freshness="cached_valid" if result.from_cache else "fresh",
                description=result.error_message or "TLS certificate verification failed.",
                details={"hostname": result.hostname, "tls_status": str(result.status)},
                timestamp_utc=ts,
                source_version="tls_service_v1",
                limitations=list(result.limitations),
            )

        if result.status == TLSStatus.NOT_APPLICABLE:
            return NormalizedEvidenceItem(
                evidence_id="ev_live_tls_01",
                source=EvidenceSourceType.TLS,
                category="tls_certificate",
                reason_code="TLS_NOT_APPLICABLE",
                status=EvidenceStatus.INCONCLUSIVE,
                direction=EvidenceDirection.NEUTRAL,
                strength=None,
                scope=EvidenceScope.HOSTNAME,
                freshness="fresh",
                description="TLS certificate check was not applicable because the address uses plain HTTP.",
                details={"hostname": result.hostname},
                timestamp_utc=ts,
                source_version="tls_service_v1",
                limitations=list(result.limitations),
            )

        code = "TLS_HANDSHAKE_FAILED" if result.status == TLSStatus.HANDSHAKE_FAILED else "TLS_UNAVAILABLE"
        return NormalizedEvidenceItem(
            evidence_id="ev_live_tls_01",
            source=EvidenceSourceType.TLS,
            category="tls_certificate",
            reason_code=code,
            status=EvidenceStatus.UNAVAILABLE,
            direction=EvidenceDirection.UNKNOWN,
            strength=None,
            scope=EvidenceScope.HOSTNAME,
            freshness="unknown",
            description=result.error_message or "TLS certificate check could not be completed.",
            details={"tls_status": str(result.status), "error_code": result.error_code},
            timestamp_utc=ts,
            source_version="tls_service_v1",
            limitations=list(result.limitations),
        )
