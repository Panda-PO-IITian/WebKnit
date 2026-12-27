"""Public Suffix List-aware registrable domain extraction for WebKnit.

This module extracts registrable domains strictly offline using the bundled
Public Suffix List (PSL) snapshot shipped with ``tldextract``. Live network
fetching and live DNS queries are explicitly disabled.

Design rules:
    * Never compute registrable domains by splitting the final two dot-labels.
    * Distinguish multi-part ICANN public suffixes (e.g. ``co.uk``, ``org.in``).
    * Use ICANN public suffixes only (``include_psl_private_domains=False``) so
      shared hosting/platform subdomains (e.g. ``*.blogspot.com``, ``*.github.io``)
      remain grouped under one registrable domain for leakage-resistant splitting.
    * Classify IPv4/IPv6 literals cleanly without assigning fake TLDs.
    * Handle IDNA/Punycode, malformed hostnames, and unknown/missing suffixes
      deterministically without raising unhandled exceptions.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import tldextract

# Strictly valid DNS label pattern after IDNA ASCII conversion (allows underscores in rare legacy hosts?
# Keep standard LDH + underscore tolerance? Let's enforce standard RFC 1035/1123 LDH labels and flag malformed.)
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HAS_WHITESPACE_OR_CTRL_RE = re.compile(r"[\s\x00-\x1f\x7f]")

INCLUDE_PSL_PRIVATE_DOMAINS = False


@dataclass(frozen=True)
class DomainInfo:
    """Structured domain extraction output for a single hostname."""

    raw_hostname: str
    normalized_hostname: str
    host_type: str  # "domain", "ipv4", "ipv6", "unknown_suffix", "malformed", "empty"
    subdomain: str
    domain: str
    suffix: str
    registrable_domain: str
    subdomain_count: int
    is_ip: bool
    is_punycode: bool
    has_known_public_suffix: bool
    is_valid_host: bool
    error_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@lru_cache(maxsize=1)
def _get_extractor() -> tldextract.TLDExtract:
    """Return a strictly offline TLDExtract instance using the bundled PSL snapshot."""
    return tldextract.TLDExtract(
        cache_dir=None,
        suffix_list_urls=(),
        fallback_to_snapshot=True,
        include_psl_private_domains=INCLUDE_PSL_PRIVATE_DOMAINS,
    )


def get_psl_provenance() -> dict[str, Any]:
    """Return library version, bundled PSL snapshot metadata, and policy settings."""
    snapshot_path = Path(tldextract.__file__).resolve().parent / ".tld_set_snapshot"
    snapshot_sha256: str | None = None
    snapshot_size_bytes: int | None = None
    if snapshot_path.exists():
        data = snapshot_path.read_bytes()
        snapshot_size_bytes = len(data)
        snapshot_sha256 = hashlib.sha256(data).hexdigest()

    return {
        "library": "tldextract",
        "library_version": getattr(tldextract, "__version__", "unknown"),
        "psl_source": "bundled tldextract .tld_set_snapshot (offline Public Suffix List snapshot)",
        "psl_snapshot_file": str(snapshot_path.name) if snapshot_path.exists() else None,
        "psl_snapshot_size_bytes": snapshot_size_bytes,
        "psl_snapshot_sha256": snapshot_sha256,
        "include_psl_private_domains": INCLUDE_PSL_PRIVATE_DOMAINS,
        "live_network_fetch_disabled": True,
        "live_dns_queries_disabled": True,
        "ip_address_handling": (
            "Detected via stdlib ipaddress; assigned host_type='ipv4' or 'ipv6', "
            "is_ip=True, empty suffix, and registrable_domain set to canonical IP string "
            "for deterministic domain-group splitting."
        ),
        "malformed_hostname_handling": (
            "Flagged with is_valid_host=False, host_type='malformed' or 'empty', "
            "empty registrable_domain, and explicit error_reason."
        ),
        "unknown_suffix_handling": (
            "Valid host syntax with no matching ICANN Public Suffix List entry is flagged "
            "with host_type='unknown_suffix', has_known_public_suffix=False, and "
            "registrable_domain left empty rather than guessing last two labels."
        ),
    }


def _try_parse_ip(candidate: str) -> tuple[str, str] | None:
    """Return (host_type, canonical_ip) if candidate is an IPv4 or IPv6 literal."""
    cleaned = candidate.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if not cleaned:
        return None
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return ("ipv4", str(ip_obj))
    return ("ipv6", str(ip_obj))


def _normalize_idna_hostname(raw_host: str) -> tuple[str | None, bool, str | None]:
    """Normalize hostname to lowercase ASCII via IDNA, returning (ascii_host, is_punycode, err)."""
    host = raw_host.strip().rstrip(".")
    if not host:
        return (None, False, "empty_hostname")
    if _HAS_WHITESPACE_OR_CTRL_RE.search(host):
        return (None, False, "whitespace_or_control_character")
    if len(host) > 253:
        return (None, False, "hostname_exceeds_253_chars")

    lowered = host.lower()
    if lowered.isascii():
        is_punycode = any(lbl.startswith("xn--") for lbl in lowered.split("."))
        return (lowered, is_punycode, None)

    # Encode non-ASCII Unicode hostnames label-by-label using standard IDNA (punycode).
    try:
        ascii_host = lowered.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return (None, False, "invalid_idna_encoding")
    is_punycode = any(lbl.startswith("xn--") for lbl in ascii_host.split("."))
    return (ascii_host, is_punycode, None)


def _validate_dns_labels(ascii_host: str) -> str | None:
    """Validate RFC 1035/1123 hostname label syntax; return error string or None."""
    if len(ascii_host) > 253:
        return "ascii_hostname_exceeds_253_chars"
    labels = ascii_host.split(".")
    if any(lbl == "" for lbl in labels):
        return "empty_label_consecutive_dots"
    for lbl in labels:
        if len(lbl) > 63:
            return "label_exceeds_63_chars"
        if not _HOSTNAME_LABEL_RE.match(lbl):
            return "invalid_dns_label_characters"
    return None


@lru_cache(maxsize=262144)
def extract_domain_info(hostname: str | None) -> DomainInfo:
    """Extract PSL-aware domain components from a hostname without network access.

    Parameters
    ----------
    hostname:
        Raw hostname string (without scheme, path, or port).

    Returns
    -------
    DomainInfo
        Structured breakdown including ``registrable_domain`` and validity flags.
    """
    if hostname is None or not isinstance(hostname, str):
        return DomainInfo(
            raw_hostname="",
            normalized_hostname="",
            host_type="empty",
            subdomain="",
            domain="",
            suffix="",
            registrable_domain="",
            subdomain_count=0,
            is_ip=False,
            is_punycode=False,
            has_known_public_suffix=False,
            is_valid_host=False,
            error_reason="missing_or_non_string_hostname",
        )

    raw = hostname.strip()
    if not raw:
        return DomainInfo(
            raw_hostname=hostname,
            normalized_hostname="",
            host_type="empty",
            subdomain="",
            domain="",
            suffix="",
            registrable_domain="",
            subdomain_count=0,
            is_ip=False,
            is_punycode=False,
            has_known_public_suffix=False,
            is_valid_host=False,
            error_reason="empty_hostname",
        )

    # 1. Check IPv4 / IPv6 literals first.
    ip_parsed = _try_parse_ip(raw)
    if ip_parsed is not None:
        ip_type, canonical_ip = ip_parsed
        return DomainInfo(
            raw_hostname=hostname,
            normalized_hostname=canonical_ip,
            host_type=ip_type,
            subdomain="",
            domain=canonical_ip,
            suffix="",
            registrable_domain=canonical_ip,
            subdomain_count=0,
            is_ip=True,
            is_punycode=False,
            has_known_public_suffix=False,
            is_valid_host=True,
            error_reason=None,
        )

    # 2. IDNA / ASCII normalization.
    ascii_host, is_punycode, idna_err = _normalize_idna_hostname(raw)
    if idna_err is not None or ascii_host is None:
        return DomainInfo(
            raw_hostname=hostname,
            normalized_hostname=raw.lower(),
            host_type="malformed",
            subdomain="",
            domain="",
            suffix="",
            registrable_domain="",
            subdomain_count=0,
            is_ip=False,
            is_punycode=is_punycode,
            has_known_public_suffix=False,
            is_valid_host=False,
            error_reason=idna_err,
        )

    # Re-check IPv4 after trailing-dot stripping (e.g. "1.2.3.4.")
    ip_after = _try_parse_ip(ascii_host)
    if ip_after is not None:
        ip_type, canonical_ip = ip_after
        return DomainInfo(
            raw_hostname=hostname,
            normalized_hostname=canonical_ip,
            host_type=ip_type,
            subdomain="",
            domain=canonical_ip,
            suffix="",
            registrable_domain=canonical_ip,
            subdomain_count=0,
            is_ip=True,
            is_punycode=False,
            has_known_public_suffix=False,
            is_valid_host=True,
            error_reason=None,
        )

    # 3. Validate DNS label syntax.
    syntax_err = _validate_dns_labels(ascii_host)
    if syntax_err is not None:
        return DomainInfo(
            raw_hostname=hostname,
            normalized_hostname=ascii_host,
            host_type="malformed",
            subdomain="",
            domain="",
            suffix="",
            registrable_domain="",
            subdomain_count=0,
            is_ip=False,
            is_punycode=is_punycode,
            has_known_public_suffix=False,
            is_valid_host=False,
            error_reason=syntax_err,
        )

    # 4. Offline Public Suffix List lookup.
    ext = _get_extractor()(ascii_host)
    subdomain = ext.subdomain
    domain = ext.domain
    suffix = ext.suffix
    registrable = f"{domain}.{suffix}" if domain and suffix else ""
    sub_count = len([s for s in subdomain.split(".") if s]) if subdomain else 0

    if not suffix or not domain:
        return DomainInfo(
            raw_hostname=hostname,
            normalized_hostname=ascii_host,
            host_type="unknown_suffix",
            subdomain=subdomain,
            domain=domain,
            suffix=suffix,
            registrable_domain="",
            subdomain_count=sub_count,
            is_ip=False,
            is_punycode=is_punycode,
            has_known_public_suffix=False,
            is_valid_host=True,
            error_reason="missing_or_unknown_public_suffix",
        )

    return DomainInfo(
        raw_hostname=hostname,
        normalized_hostname=ascii_host,
        host_type="domain",
        subdomain=subdomain,
        domain=domain,
        suffix=suffix,
        registrable_domain=registrable,
        subdomain_count=sub_count,
        is_ip=False,
        is_punycode=is_punycode,
        has_known_public_suffix=True,
        is_valid_host=True,
        error_reason=None,
    )
