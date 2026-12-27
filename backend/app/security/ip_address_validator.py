"""Strict IPv4 and IPv6 destination validation for WebKnit SSRF prevention.

Security guarantees:
    * Allows ONLY globally routable public unicast IPv4 and IPv6 addresses.
    * Explicitly blocks loopback, RFC 1918 private, RFC 6598 Carrier-Grade NAT
      (100.64.0.0/10), link-local & cloud metadata (169.254.0.0/16), unspecified,
      multicast, reserved, documentation (TEST-NET-1/2/3, 2001:db8::/32),
      benchmarking (198.18.0.0/15, 2001:2::/48), IPv6 ULA (fc00::/7), IPv6
      link-local (fe80::/10), NAT64 prefixes, and IPv4-mapped IPv6 addresses
      pointing to restricted targets.
    * Rejects IPv6 zone identifiers (``%eth0``) and nonstandard IPv4 encodings
      (decimal integers, octal, hex, or shorthand dotted notations like ``127.1``).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

_IPV4_STRICT_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_ALL_DIGITS_RE = re.compile(r"^\d+$")
_HEX_TOKEN_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
_NUMERIC_DOTTED_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$", re.IGNORECASE)

# Explicit IPv4 non-global & special-purpose blocks (defense-in-depth alongside ip.is_global)
_BLOCKED_IPV4_NETWORKS: tuple[tuple[ipaddress.IPv4Network, str], ...] = (
    (ipaddress.ip_network("0.0.0.0/8"), "unspecified_ipv4"),
    (ipaddress.ip_network("10.0.0.0/8"), "private_ipv4_rfc1918"),
    (ipaddress.ip_network("100.64.0.0/10"), "carrier_grade_nat_rfc6598"),
    (ipaddress.ip_network("127.0.0.0/8"), "loopback_ipv4"),
    (ipaddress.ip_network("169.254.169.254/32"), "cloud_metadata_endpoint"),
    (ipaddress.ip_network("169.254.170.2/32"), "cloud_metadata_endpoint"),
    (ipaddress.ip_network("169.254.0.0/16"), "link_local_ipv4"),
    (ipaddress.ip_network("172.16.0.0/12"), "private_ipv4_rfc1918"),
    (ipaddress.ip_network("192.0.0.0/24"), "ietf_protocol_assignment"),
    (ipaddress.ip_network("192.0.2.0/24"), "documentation_ipv4_rfc5737"),
    (ipaddress.ip_network("192.88.99.0/24"), "deprecated_6to4_relay"),
    (ipaddress.ip_network("192.168.0.0/16"), "private_ipv4_rfc1918"),
    (ipaddress.ip_network("198.18.0.0/15"), "benchmarking_ipv4_rfc2544"),
    (ipaddress.ip_network("198.51.100.0/24"), "documentation_ipv4_rfc5737"),
    (ipaddress.ip_network("203.0.113.0/24"), "documentation_ipv4_rfc5737"),
    (ipaddress.ip_network("224.0.0.0/4"), "multicast_ipv4"),
    (ipaddress.ip_network("240.0.0.0/4"), "reserved_ipv4"),
    (ipaddress.ip_network("255.255.255.255/32"), "broadcast_ipv4"),
)

# Explicit IPv6 non-global & special-purpose blocks
_BLOCKED_IPV6_NETWORKS: tuple[tuple[ipaddress.IPv6Network, str], ...] = (
    (ipaddress.ip_network("::/128"), "unspecified_ipv6"),
    (ipaddress.ip_network("::1/128"), "loopback_ipv6"),
    (ipaddress.ip_network("100::/64"), "discard_ipv6_rfc6666"),
    (ipaddress.ip_network("2001:2::/48"), "benchmarking_ipv6_rfc5180"),
    (ipaddress.ip_network("2001:10::/28"), "orchid_ipv6"),
    (ipaddress.ip_network("2001:20::/28"), "orchid_v2_ipv6"),
    (ipaddress.ip_network("2001:db8::/32"), "documentation_ipv6_rfc3849"),
    (ipaddress.ip_network("fc00::/7"), "unique_local_ipv6_ula"),
    (ipaddress.ip_network("fe80::/10"), "link_local_ipv6"),
    (ipaddress.ip_network("fec0::/10"), "deprecated_site_local_ipv6"),
    (ipaddress.ip_network("ff00::/8"), "multicast_ipv6"),
    # Cloud metadata IPv6 endpoints (e.g., AWS IMDSv2 fd00:ec2::254 already in fc00::/7)
    (ipaddress.ip_network("64:ff9b::/96"), "nat64_well_known_prefix"),
    (ipaddress.ip_network("64:ff9b:1::/48"), "nat64_local_use_prefix"),
)


@dataclass(frozen=True)
class IPValidationResult:
    """Outcome of validating a single IP address string."""

    raw_value: str
    canonical_ip: str | None
    ip_version: int | None  # 4 or 6
    is_allowed_public: bool
    block_reason: str | None = None


def is_suspicious_nonstandard_ip_literal(hostname: str) -> str | None:
    """Detect ambiguous/nonstandard IPv4 notations (octal, hex, integer, shorthand) or IPv6 zone IDs.

    Returns a descriptive rejection reason if suspicious, otherwise ``None``.
    """
    cleaned = hostname.strip()
    if not cleaned:
        return "empty_hostname"

    # Reject IPv6 zone identifiers like [fe80::1%eth0] or fe80::1%25eth0
    if "%" in cleaned:
        return "ipv6_zone_identifier_rejected"

    unbracketed = cleaned[1:-1] if (cleaned.startswith("[") and cleaned.endswith("]")) else cleaned

    # Pure integer decimal or hex host (e.g., 2130706433, 0x7f000001)
    if _ALL_DIGITS_RE.match(unbracketed) or _HEX_TOKEN_RE.match(unbracketed):
        return "nonstandard_numeric_ipv4_encoding"

    # Shorthand dotted numeric host (e.g., 127.1, 10.0.1, 0x7f.0.0.1, 0177.0.0.1)
    if _NUMERIC_DOTTED_RE.match(unbracketed):
        parts = unbracketed.split(".")
        if len(parts) != 4:
            return "shorthand_ipv4_notation_rejected"
        for part in parts:
            if part.lower().startswith("0x"):
                return "hex_ipv4_notation_rejected"
            if len(part) > 1 and part.startswith("0"):
                return "octal_ipv4_notation_rejected"
        if not _IPV4_STRICT_RE.match(unbracketed):
            return "nonstandard_numeric_ipv4_encoding"

    return None


def validate_ip_address(raw_ip: str) -> IPValidationResult:
    """Validate that ``raw_ip`` is a strictly canonical, globally routable public IP address."""
    cleaned = raw_ip.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]

    if not cleaned:
        return IPValidationResult(raw_ip, None, None, False, "empty_ip")

    if "%" in cleaned:
        return IPValidationResult(raw_ip, None, None, False, "ipv6_zone_identifier_rejected")

    nonstandard_err = is_suspicious_nonstandard_ip_literal(cleaned)
    if nonstandard_err is not None:
        return IPValidationResult(raw_ip, None, None, False, nonstandard_err)

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return IPValidationResult(raw_ip, None, None, False, "invalid_ip_syntax")

    if isinstance(ip_obj, ipaddress.IPv4Address):
        for net, reason in _BLOCKED_IPV4_NETWORKS:
            if ip_obj in net:
                return IPValidationResult(raw_ip, str(ip_obj), 4, False, reason)
        if (
            not ip_obj.is_global
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return IPValidationResult(raw_ip, str(ip_obj), 4, False, "non_global_ipv4")
        return IPValidationResult(raw_ip, str(ip_obj), 4, True, None)

    # IPv6 validation — unwrap IPv4-mapped IPv6 addresses explicitly!
    mapped_v4 = ip_obj.ipv4_mapped
    if mapped_v4 is not None:
        v4_check = validate_ip_address(str(mapped_v4))
        if not v4_check.is_allowed_public:
            return IPValidationResult(
                raw_ip,
                str(ip_obj),
                6,
                False,
                f"ipv4_mapped_ipv6_{v4_check.block_reason}",
            )
        # Even if mapped to a public IPv4, disallow IPv4-mapped IPv6 ambiguity in active fetches
        return IPValidationResult(raw_ip, str(ip_obj), 6, False, "ipv4_mapped_ipv6_not_permitted")

    # Unwrap 6to4 / Teredo transition mechanisms that may embed restricted IPv4 addresses
    if ip_obj.sixtofour is not None:
        return IPValidationResult(raw_ip, str(ip_obj), 6, False, "sixtofour_transition_ipv6_blocked")
    if ip_obj.teredo is not None:
        return IPValidationResult(raw_ip, str(ip_obj), 6, False, "teredo_transition_ipv6_blocked")

    for net, reason in _BLOCKED_IPV6_NETWORKS:
        if ip_obj in net:
            return IPValidationResult(raw_ip, str(ip_obj), 6, False, reason)

    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or ip_obj.is_site_local
    ):
        return IPValidationResult(raw_ip, str(ip_obj), 6, False, "non_global_ipv6")

    return IPValidationResult(raw_ip, str(ip_obj), 6, True, None)


def validate_ip_set_all_public(ip_strings: list[str]) -> tuple[list[str], list[IPValidationResult]]:
    """Validate ALL resolved IP addresses; if ANY single address is restricted, caller must block."""
    valid_public: list[str] = []
    rejected: list[IPValidationResult] = []
    for raw in ip_strings:
        res = validate_ip_address(raw)
        if res.is_allowed_public and res.canonical_ip is not None:
            if res.canonical_ip not in valid_public:
                valid_public.append(res.canonical_ip)
        else:
            rejected.append(res)
    return (valid_public, rejected)
