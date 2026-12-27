"""Conservative, strictly offline URL normalization and structural parsing.

Security notice:
    All dataset URLs are treated as inert strings. This module performs pure
    local string parsing and hashing only; it never issues DNS queries, HTTP
    requests, or browser visits.

Normalization policy (conservative):
    * Preserves ``original_url`` verbatim in a separate field.
    * Normalizes scheme and hostname to lowercase, with IDNA ASCII encoding
      for internationalized hostnames via ``domain_extraction``.
    * Strips default ports (``:80`` for ``http``, ``:443`` for ``https``) in
      ``normalized_url`` while recording whether an explicit port existed.
    * Normalizes empty path on explicit http/https URLs to ``/`` (RFC 3986
      scheme-based normalization) while preserving all non-empty paths verbatim
      (case, segments, and trailing slashes intact).
    * Preserves query strings, parameter values, and parameter ordering verbatim.
    * Preserves URL fragments verbatim.
    * Does NOT invent ``http://`` or ``https://`` when the source URL omits a
      scheme; instead parses authority conservatively and records
      ``has_explicit_scheme=False``.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlsplit

from ml.data.domain_extraction import DomainInfo, extract_domain_info

_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$", re.DOTALL)
_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443, "ftp": 21}


@dataclass(frozen=True)
class NormalizedURL:
    """Canonical representation of an inert URL string."""

    original_url: str
    normalized_url: str
    scheme: str
    has_explicit_scheme: bool
    hostname: str
    registrable_domain: str
    suffix: str
    subdomain: str
    subdomain_count: int
    host_type: str
    port: int | None
    has_explicit_port: bool
    path: str
    query: str
    fragment: str
    is_ip: bool
    is_punycode: bool
    is_valid_url: bool
    url_fingerprint: str
    parse_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _split_netloc_conservatively(netloc: str) -> tuple[str | None, str, int | None, str | None]:
    """Split netloc into (userinfo, raw_host, port, parse_error) without raising."""
    userinfo: str | None = None
    hostport = netloc
    if "@" in hostport:
        userinfo, hostport = hostport.rsplit("@", 1)

    if not hostport:
        return (userinfo, "", None, "empty_host_in_netloc")

    # Bracketed IPv6 literal: [2001:db8::1]:8080
    if hostport.startswith("["):
        close_idx = hostport.find("]")
        if close_idx == -1:
            return (userinfo, hostport, None, "unclosed_ipv6_bracket")
        raw_host = hostport[: close_idx + 1]
        rest = hostport[close_idx + 1 :]
        if not rest:
            return (userinfo, raw_host, None, None)
        if rest.startswith(":"):
            port_str = rest[1:]
            if port_str == "":
                return (userinfo, raw_host, None, None)
            if port_str.isdigit():
                port_val = int(port_str)
                if 1 <= port_val <= 65535:
                    return (userinfo, raw_host, port_val, None)
                return (userinfo, raw_host, None, "port_out_of_range")
            return (userinfo, raw_host, None, "non_numeric_port")
        return (userinfo, raw_host, None, "unexpected_trailing_chars_after_ipv6")

    # IPv4 or domain host with optional :port
    if ":" in hostport:
        host_part, port_str = hostport.rsplit(":", 1)
        if port_str == "":
            return (userinfo, host_part, None, None)
        if port_str.isdigit():
            port_val = int(port_str)
            if 1 <= port_val <= 65535:
                return (userinfo, host_part, port_val, None)
            return (userinfo, host_part, None, "port_out_of_range")
        return (userinfo, hostport, None, "invalid_port_syntax")

    return (userinfo, hostport, None, None)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def normalize_url(raw_url: str | None) -> NormalizedURL:
    """Parse and conservatively normalize an inert URL string.

    Parameters
    ----------
    raw_url:
        Raw URL string from a dataset or user input.

    Returns
    -------
    NormalizedURL
        Normalized components, PSL registrable domain, and SHA-256 fingerprint.
    """
    if raw_url is None or not isinstance(raw_url, str):
        return NormalizedURL(
            original_url="" if raw_url is None else str(raw_url),
            normalized_url="",
            scheme="",
            has_explicit_scheme=False,
            hostname="",
            registrable_domain="",
            suffix="",
            subdomain="",
            subdomain_count=0,
            host_type="empty",
            port=None,
            has_explicit_port=False,
            path="",
            query="",
            fragment="",
            is_ip=False,
            is_punycode=False,
            is_valid_url=False,
            url_fingerprint=_sha256_hex(""),
            parse_error="missing_or_non_string_url",
        )

    stripped = raw_url.strip()
    if not stripped:
        return NormalizedURL(
            original_url=raw_url,
            normalized_url="",
            scheme="",
            has_explicit_scheme=False,
            hostname="",
            registrable_domain="",
            suffix="",
            subdomain="",
            subdomain_count=0,
            host_type="empty",
            port=None,
            has_explicit_port=False,
            path="",
            query="",
            fragment="",
            is_ip=False,
            is_punycode=False,
            is_valid_url=False,
            url_fingerprint=_sha256_hex(""),
            parse_error="empty_url",
        )

    # Detect whether an explicit URI scheme with "://" is present.
    # Avoid misclassifying "example.com:8080/path" as a scheme named "example.com".
    has_explicit_scheme = False
    scheme = ""
    candidate_for_split = stripped

    if "://" in stripped:
        scheme_candidate, remainder = stripped.split("://", 1)
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*$", scheme_candidate):
            has_explicit_scheme = True
            scheme = scheme_candidate.lower()
            candidate_for_split = f"{scheme}://{remainder}"
    elif stripped.startswith("//"):
        has_explicit_scheme = False
        candidate_for_split = stripped
    else:
        # Check non-hierarchical schemes like mailto:, javascript:, data:
        match = _SCHEME_PREFIX_RE.match(stripped)
        if match and match.group(1).lower() in {"mailto", "javascript", "data", "about", "tel"}:
            scheme = match.group(1).lower()
            has_explicit_scheme = True
            norm_non_hier = f"{scheme}:{match.group(2)}"
            return NormalizedURL(
                original_url=raw_url,
                normalized_url=norm_non_hier,
                scheme=scheme,
                has_explicit_scheme=True,
                hostname="",
                registrable_domain="",
                suffix="",
                subdomain="",
                subdomain_count=0,
                host_type="empty",
                port=None,
                has_explicit_port=False,
                path=match.group(2),
                query="",
                fragment="",
                is_ip=False,
                is_punycode=False,
                is_valid_url=False,
                url_fingerprint=_sha256_hex(norm_non_hier),
                parse_error="non_hierarchical_scheme",
            )
        # Bare host/path URL without scheme (e.g. "www.example.com/login?a=1")
        candidate_for_split = f"//{stripped}"

    try:
        parts = urlsplit(candidate_for_split)
    except ValueError as exc:
        return NormalizedURL(
            original_url=raw_url,
            normalized_url=stripped,
            scheme=scheme,
            has_explicit_scheme=has_explicit_scheme,
            hostname="",
            registrable_domain="",
            suffix="",
            subdomain="",
            subdomain_count=0,
            host_type="malformed",
            port=None,
            has_explicit_port=False,
            path="",
            query="",
            fragment="",
            is_ip=False,
            is_punycode=False,
            is_valid_url=False,
            url_fingerprint=_sha256_hex(stripped),
            parse_error=f"urlsplit_error:{exc}",
        )

    userinfo, raw_host, port, netloc_err = _split_netloc_conservatively(parts.netloc)
    domain_info: DomainInfo = extract_domain_info(raw_host)

    has_explicit_port = port is not None
    # Strip default port only in canonical string when scheme is explicitly known
    canonical_port = port
    if canonical_port is not None and scheme in _DEFAULT_PORTS and canonical_port == _DEFAULT_PORTS[scheme]:
        canonical_port = None

    # Preserve path verbatim; only normalize empty path to "/" for explicit http/https URLs
    # when there is a valid host.
    raw_path = parts.path or ""
    canonical_path = raw_path
    if has_explicit_scheme and scheme in {"http", "https"} and canonical_path == "" and domain_info.normalized_hostname:
        canonical_path = "/"

    # Reconstruct canonical host (bracket IPv6 literals)
    norm_host = domain_info.normalized_hostname
    host_for_url = f"[{norm_host}]" if domain_info.host_type == "ipv6" else norm_host
    authority = host_for_url
    if userinfo is not None:
        authority = f"{userinfo}@{authority}"
    if canonical_port is not None:
        authority = f"{authority}:{canonical_port}"

    prefix = f"{scheme}://{authority}" if has_explicit_scheme else authority
    normalized = f"{prefix}{canonical_path}"
    if parts.query:
        normalized = f"{normalized}?{parts.query}"
    elif "?" in stripped and not parts.fragment and stripped.endswith("?"):
        # Preserve trailing empty query marker conservatively
        normalized = f"{normalized}?"
    if parts.fragment:
        normalized = f"{normalized}#{parts.fragment}"

    parse_error = netloc_err or domain_info.error_reason
    is_valid_url = netloc_err is None and domain_info.is_valid_host

    return NormalizedURL(
        original_url=raw_url,
        normalized_url=normalized,
        scheme=scheme,
        has_explicit_scheme=has_explicit_scheme,
        hostname=norm_host,
        registrable_domain=domain_info.registrable_domain,
        suffix=domain_info.suffix,
        subdomain=domain_info.subdomain,
        subdomain_count=domain_info.subdomain_count,
        host_type=domain_info.host_type,
        port=port,
        has_explicit_port=has_explicit_port,
        path=raw_path,
        query=parts.query or "",
        fragment=parts.fragment or "",
        is_ip=domain_info.is_ip,
        is_punycode=domain_info.is_punycode,
        is_valid_url=is_valid_url,
        url_fingerprint=_sha256_hex(normalized),
        parse_error=parse_error,
    )


def extract_metrics_from_parsed(parsed: NormalizedURL) -> dict[str, Any]:
    """Compute inert local lexical and structural URL audit metrics from a ``NormalizedURL``."""
    text = parsed.original_url.strip()
    raw_path = parsed.path
    has_nonroot_path = len(raw_path) > 1 or (len(raw_path) == 1 and raw_path != "/")
    path_segments = [seg for seg in raw_path.split("/") if seg]
    path_depth = len(path_segments)

    has_query = len(parsed.query) > 0
    if has_query:
        query_param_count = len([p for p in re.split(r"[&;]", parsed.query) if p != ""])
    else:
        query_param_count = 0

    has_fragment = len(parsed.fragment) > 0
    has_at_symbol = "@" in text
    has_double_slash_in_path = "//" in raw_path
    hyphen_in_host = "-" in parsed.hostname
    percent_count = text.count("%")
    digit_count = sum(ch.isdigit() for ch in text)
    special_char_count = sum(text.count(ch) for ch in ("@", "-", "_", "?", "=", "&", "%", "~", "+"))

    return {
        "url_length": len(text),
        "scheme": parsed.scheme or "missing",
        "has_explicit_scheme": parsed.has_explicit_scheme,
        "is_https": parsed.scheme == "https",
        "is_http": parsed.scheme == "http",
        "hostname_length": len(parsed.hostname),
        "subdomain_count": parsed.subdomain_count,
        "path_length": len(raw_path),
        "path_depth": path_depth,
        "has_nonroot_path": has_nonroot_path,
        "has_query": has_query,
        "query_param_count": query_param_count,
        "has_fragment": has_fragment,
        "is_ip": parsed.is_ip,
        "is_punycode": parsed.is_punycode,
        "has_explicit_port": parsed.has_explicit_port,
        "has_at_symbol": has_at_symbol,
        "has_double_slash_in_path": has_double_slash_in_path,
        "hyphen_in_host": hyphen_in_host,
        "percent_count": percent_count,
        "digit_count": digit_count,
        "special_char_count": special_char_count,
        "host_type": parsed.host_type,
        "is_valid_url": parsed.is_valid_url,
    }


def extract_url_structure_metrics(raw_url: str | None) -> dict[str, Any]:
    """Compute inert local lexical and structural URL audit metrics.

    Used strictly for Block 2 exploratory auditing and bias analysis.
    """
    return extract_metrics_from_parsed(normalize_url(raw_url))


def parse_url_record(raw_url: str | None) -> dict[str, Any]:
    """Single-pass normalization + inert structural metrics extraction for DataFrame pipelines."""
    parsed = normalize_url(raw_url)
    metrics = extract_metrics_from_parsed(parsed)
    return {
        "original_url": parsed.original_url,
        "normalized_url": parsed.normalized_url,
        "url_fingerprint": parsed.url_fingerprint,
        "hostname": parsed.hostname,
        "registrable_domain": parsed.registrable_domain,
        "suffix": parsed.suffix,
        "subdomain": parsed.subdomain,
        "port": parsed.port,
        "parse_error": parsed.parse_error,
        **metrics,
    }
