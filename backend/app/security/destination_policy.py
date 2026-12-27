"""Strict URL destination policy preventing SSRF prior to DNS or TCP connections.

Enforces:
    * Explicit ``http`` / ``https`` scheme only (blocks ``file``, ``ftp``,
      ``gopher``, ``javascript``, ``data``, ``ws``, ``wss``, and scheme-less ambiguity).
    * Strict parser agreement across ``ml.data.url_normalization.normalize_url``,
      ``urllib.parse.urlsplit``, and ``httpx.URL`` so parser-differential SSRF
      payloads (backslashes, userinfo ``@``, whitespace/control chars) are rejected.
    * Port allowlisting (TCP 80 for HTTP, TCP 443 for HTTPS; arbitrary ports blocked).
    * Internal/cloud-metadata hostname & suffix blocking (``localhost``, ``.local``,
      ``.internal``, ``.arpa``, single-label internal hostnames, ``metadata.google.internal``).
    * Immediate IP-literal validation via ``ip_address_validator.py`` including
      rejection of octal/hex/decimal-integer IPv4 and IPv6 zone identifiers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from backend.app.security.ip_address_validator import (
    is_suspicious_nonstandard_ip_literal,
    validate_ip_address,
)
from ml.data.url_normalization import normalize_url

ALLOWED_ACTIVE_SCHEMES: frozenset[str] = frozenset({"http", "https"})
DEFAULT_ALLOWED_PORTS: frozenset[int] = frozenset({80, 443})
_CTRL_OR_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")

_BLOCKED_EXACT_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "broadcasthost",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
        "kubernetes",
        "kubernetes.default",
        "kubernetes.default.svc",
        "host.docker.internal",
        "gateway.docker.internal",
    }
)

_BLOCKED_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
    ".arpa",
    ".intranet",
    ".lan",
    ".corp",
    ".private",
    ".cluster.local",
    ".svc.cluster.local",
)


class DestinationPolicyError(Exception):
    """Raised when a URL fails WebKnit's SSRF destination boundary policy."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message


@dataclass(frozen=True)
class ValidatedURLTarget:
    """Strictly validated HTTP(S) target approved for DNS resolution or direct IP pinning."""

    original_url: str
    canonical_url: str
    scheme: str
    hostname: str  # lowercase IDNA ASCII hostname or canonical IP
    port: int
    path_and_query: str
    is_ip_literal: bool
    registrable_domain: str


def _is_blocked_internal_hostname(ascii_host: str) -> str | None:
    lowered = ascii_host.strip().lower().rstrip(".")
    if not lowered:
        return "empty_hostname"
    if lowered in _BLOCKED_EXACT_HOSTNAMES:
        return "restricted_internal_or_metadata_hostname"
    for suffix in _BLOCKED_HOSTNAME_SUFFIXES:
        if lowered.endswith(suffix):
            return f"restricted_hostname_suffix:{suffix}"
    # Reject single-label hostnames (e.g., "intranet", "redis", "db") — public domains contain a dot
    if "." not in lowered:
        return "single_label_internal_hostname_blocked"
    return None


def validate_active_destination(
    raw_url: str,
    *,
    allowed_ports: frozenset[int] = DEFAULT_ALLOWED_PORTS,
    require_https: bool = False,
    allow_ip_literals: bool = True,
    max_url_length: int = 2048,
) -> ValidatedURLTarget:
    """Validate an untrusted URL against WebKnit's strict SSRF destination policy.

    Raises ``DestinationPolicyError`` on any disallowed scheme, port, internal/private
    destination, nonstandard IP notation, userinfo smuggling, or parser disagreement.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise DestinationPolicyError("INVALID_URL", "URL must be a non-empty string.")

    cleaned = raw_url.strip()
    if len(cleaned) > max_url_length:
        raise DestinationPolicyError("URL_TOO_LONG", f"URL exceeds {max_url_length} characters.")

    if _CTRL_OR_WS_RE.search(cleaned):
        raise DestinationPolicyError(
            "INVALID_URL", "URL contains whitespace or control characters."
        )

    if "\\" in cleaned:
        raise DestinationPolicyError(
            "PARSER_AMBIGUITY_REJECTED",
            "URL contains backslashes which can cause parser differentials across HTTP clients.",
        )

    # 1. Require explicit scheme:// — never silently invent http:// for active connections
    if "://" not in cleaned:
        raise DestinationPolicyError(
            "UNSUPPORTED_SCHEME",
            "Active security checks require an explicit http:// or https:// scheme.",
        )

    scheme_prefix = cleaned.split("://", 1)[0].lower()
    if scheme_prefix not in ALLOWED_ACTIVE_SCHEMES:
        raise DestinationPolicyError(
            "UNSUPPORTED_SCHEME",
            f"Scheme '{scheme_prefix}' is not permitted for active network checks.",
        )
    if require_https and scheme_prefix != "https":
        raise DestinationPolicyError(
            "HTTPS_REQUIRED",
            "This security check requires an https:// destination.",
        )

    # 2. Parse with WebKnit's canonical normalize_url, stdlib urlsplit, AND httpx.URL
    #    Reject any parser disagreement!
    norm = normalize_url(cleaned)
    try:
        std_parts = urlsplit(cleaned)
    except ValueError as exc:
        raise DestinationPolicyError("INVALID_URL", f"URL parsing failed: {exc}") from exc

    if "@" in std_parts.netloc:
        raise DestinationPolicyError(
            "USERINFO_NOT_ALLOWED_IN_ACTIVE_FETCH",
            "URLs containing '@' userinfo credentials are rejected before active connections.",
        )

    try:
        httpx_url = httpx.URL(cleaned)
    except Exception as exc:
        raise DestinationPolicyError("INVALID_URL", f"HTTP URL parsing failed: {exc}") from exc

    # Check nonstandard IP notation or IPv6 zone IDs on the raw authority host BEFORE normalization
    raw_authority_host = std_parts.netloc
    if raw_authority_host.startswith("["):
        close = raw_authority_host.find("]")
        raw_host_token = raw_authority_host[: close + 1] if close != -1 else raw_authority_host
    else:
        raw_host_token = raw_authority_host.split(":", 1)[0]

    nonstd_err = is_suspicious_nonstandard_ip_literal(raw_host_token)
    if nonstd_err is not None:
        raise DestinationPolicyError(
            "RESTRICTED_OR_AMBIGUOUS_IP",
            f"Destination hostname rejected ({nonstd_err}).",
        )

    if not norm.is_valid_url or not norm.hostname:
        raise DestinationPolicyError(
            "INVALID_URL",
            f"Destination hostname is invalid ({norm.parse_error or 'invalid_host'}).",
        )

    # Verify strict agreement between parsers on scheme and host
    httpx_host = (httpx_url.host or "").lower().rstrip(".")
    norm_host = norm.hostname.lower().rstrip(".")
    if httpx_url.scheme.lower() != norm.scheme or httpx_host != norm_host:
        raise DestinationPolicyError(
            "PARSER_DISAGREEMENT_REJECTED",
            "URL parsers disagreed on destination scheme or hostname; connection blocked.",
        )

    # 3. Validate destination port strictly
    default_port = 443 if norm.scheme == "https" else 80
    effective_port = norm.port if norm.port is not None else default_port
    httpx_port = httpx_url.port if httpx_url.port is not None else default_port
    if effective_port != httpx_port:
        raise DestinationPolicyError(
            "PARSER_DISAGREEMENT_REJECTED",
            "URL parsers disagreed on destination port; connection blocked.",
        )
    if effective_port not in allowed_ports:
        raise DestinationPolicyError(
            "RESTRICTED_PORT",
            f"Destination TCP port {effective_port} is blocked (allowed ports: {sorted(allowed_ports)}).",
        )
    if norm.scheme == "http" and effective_port == 443:
        raise DestinationPolicyError("PORT_SCHEME_MISMATCH", "HTTP requests to port 443 are blocked.")
    if norm.scheme == "https" and effective_port == 80:
        raise DestinationPolicyError("PORT_SCHEME_MISMATCH", "HTTPS requests to port 80 are blocked.")

    # 4. Validate IP literal OR DNS hostname policy
    if norm.is_ip:
        if not allow_ip_literals:
            raise DestinationPolicyError(
                "IP_LITERAL_NOT_PERMITTED",
                "IP address literal destinations are not allowed for this operation.",
            )
        ip_check = validate_ip_address(norm_host)
        if not ip_check.is_allowed_public or ip_check.canonical_ip is None:
            raise DestinationPolicyError(
                "RESTRICTED_IP_DESTINATION",
                f"Destination IP address is restricted ({ip_check.block_reason}).",
            )
        final_host = ip_check.canonical_ip
    else:
        blocked_host_reason = _is_blocked_internal_hostname(norm_host)
        if blocked_host_reason is not None:
            raise DestinationPolicyError(
                "RESTRICTED_HOSTNAME",
                f"Destination hostname is blocked by SSRF policy ({blocked_host_reason}).",
            )
        final_host = norm_host

    path = std_parts.path or "/"
    path_and_query = f"{path}?{std_parts.query}" if std_parts.query else path
    host_display = f"[{final_host}]" if ":" in final_host else final_host
    port_part = "" if effective_port == default_port else f":{effective_port}"
    canonical_url = f"{norm.scheme}://{host_display}{port_part}{path_and_query}"

    return ValidatedURLTarget(
        original_url=cleaned,
        canonical_url=canonical_url,
        scheme=norm.scheme,
        hostname=final_host,
        port=effective_port,
        path_and_query=path_and_query,
        is_ip_literal=norm.is_ip,
        registrable_domain=norm.registrable_domain,
    )
