"""SSRF-safe DNS resolution and validated IP pinning helper.

Security guarantees:
    * Resolves both ``A`` (IPv4) and ``AAAA`` (IPv6) records using ``dnspython``
      with explicit absolute FQDNs (trailing dot, ``search=False``) so local OS
      search suffixes never resolve internal corporate hosts.
    * Validates EVERY returned IP address via ``validate_ip_set_all_public``.
    * If a hostname returns a MIXTURE of public and restricted/private IP
      addresses, the ENTIRE destination is rejected (never picks the public IP
      and ignores the private answer).
    * Supports clean dependency injection of a custom resolver callable for
      deterministic DNS-rebinding and SSRF unit tests without live network traffic.
"""

from __future__ import annotations

import socket
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

import dns.exception
import dns.name
import dns.resolver

from backend.app.security.destination_policy import (
    DestinationPolicyError,
    ValidatedURLTarget,
)
from backend.app.security.ip_address_validator import (
    validate_ip_address,
    validate_ip_set_all_public,
)

# Injectable resolver signature: (ascii_hostname, query_timeout, total_lifetime) -> list[str]
AddressResolverFn = Callable[[str, float, float], list[str]]


class RestrictedDestinationError(DestinationPolicyError):
    """Raised when DNS resolves to any private, loopback, metadata, or non-global IP."""


class DNSResolutionError(Exception):
    """Raised when DNS resolution times out, returns NXDOMAIN, or has no A/AAAA records."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message


@dataclass(frozen=True)
class PinnedDestination:
    """Validated public destination pinned to one exact resolved IP address."""

    target: ValidatedURLTarget
    pinned_ip: str
    ip_family: int  # socket.AF_INET or socket.AF_INET6
    validated_ips: tuple[str, ...]
    resolved_at_utc: str
    resolution_latency_ms: float


def resolve_a_aaaa_dnspython(
    hostname: str,
    query_timeout: float = 2.0,
    total_lifetime: float = 4.0,
) -> list[str]:
    """Resolve A and AAAA records via dnspython with strict absolute FQDN and timeouts."""
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = query_timeout
    resolver.lifetime = min(query_timeout, total_lifetime)
    resolver.search = []  # Strictly prohibit search-suffix expansion!

    fqdn = dns.name.from_text(hostname.rstrip(".") + ".")
    ips: list[str] = []
    saw_nxdomain = False
    saw_timeout = False
    deadline = time.monotonic() + total_lifetime

    for rdtype in ("A", "AAAA"):
        remaining = deadline - time.monotonic()
        if remaining <= 0.05:
            saw_timeout = True
            break
        try:
            answer = resolver.resolve(
                fqdn,
                rdtype,
                lifetime=min(query_timeout, remaining),
                search=False,
            )
            for rdata in answer:
                ips.append(rdata.to_text())
        except dns.resolver.NXDOMAIN:
            saw_nxdomain = True
            break
        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NoNameservers as exc:
            raise DNSResolutionError("DNS_NO_NAMESERVERS", "DNS resolver returned SERVFAIL / no nameservers.") from exc
        except dns.exception.Timeout:
            saw_timeout = True
            continue
        except dns.exception.DNSException as exc:
            raise DNSResolutionError("DNS_ERROR", f"DNS lookup failed ({type(exc).__name__}).") from exc

    if ips:
        return ips
    if saw_nxdomain:
        raise DNSResolutionError("DNS_NXDOMAIN", f"Hostname '{hostname}' does not exist in DNS (NXDOMAIN).")
    if saw_timeout:
        raise DNSResolutionError("DNS_TIMEOUT", f"DNS resolution timed out for '{hostname}'.")
    raise DNSResolutionError("DNS_NO_RECORDS", f"No A or AAAA records found for '{hostname}'.")


def resolve_and_pin_destination(
    target: ValidatedURLTarget,
    *,
    query_timeout: float = 2.0,
    total_lifetime: float = 4.0,
    address_resolver: AddressResolverFn | None = None,
) -> PinnedDestination:
    """Resolve ``target``, validate EVERY returned IP, and pin to one validated public IP.

    If ``target`` is already a validated public IP literal, pins directly without DNS.
    If DNS returns ANY restricted/private IP (even alongside public IPs), raises
    ``RestrictedDestinationError`` immediately.
    """
    t0 = time.perf_counter()
    resolved_at = datetime.now(UTC).isoformat()

    if target.is_ip_literal:
        check = validate_ip_address(target.hostname)
        if not check.is_allowed_public or check.canonical_ip is None:
            raise RestrictedDestinationError(
                "RESTRICTED_IP_DESTINATION",
                f"Literal IP destination blocked ({check.block_reason}).",
            )
        family = socket.AF_INET6 if check.ip_version == 6 else socket.AF_INET
        return PinnedDestination(
            target=target,
            pinned_ip=check.canonical_ip,
            ip_family=family,
            validated_ips=(check.canonical_ip,),
            resolved_at_utc=resolved_at,
            resolution_latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )

    resolver_fn = address_resolver or resolve_a_aaaa_dnspython
    raw_ips = resolver_fn(target.hostname, query_timeout, total_lifetime)
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    if not raw_ips:
        raise DNSResolutionError("DNS_NO_RECORDS", f"No IP addresses returned for '{target.hostname}'.")

    valid_public, rejected = validate_ip_set_all_public(raw_ips)
    if rejected:
        reasons = sorted({r.block_reason or "restricted_ip" for r in rejected})
        code = "MIXED_RESTRICTED_DNS_ANSWERS" if valid_public else "RESTRICTED_DNS_ANSWER"
        raise RestrictedDestinationError(
            code,
            f"Blocked active connection because DNS resolved to restricted destination(s): {', '.join(reasons)}.",
        )

    if not valid_public:
        raise DNSResolutionError("DNS_NO_RECORDS", "No valid public IP addresses returned by DNS.")

    # Prefer IPv4 first when both IPv4 and IPv6 are validated (best compatibility on Windows laptops),
    # falling back to validated public IPv6 cleanly.
    chosen_ip = next((ip for ip in valid_public if ":" not in ip), valid_public[0])
    family = socket.AF_INET6 if ":" in chosen_ip else socket.AF_INET

    return PinnedDestination(
        target=target,
        pinned_ip=chosen_ip,
        ip_family=family,
        validated_ips=tuple(valid_public),
        resolved_at_utc=resolved_at,
        resolution_latency_ms=latency_ms,
    )
