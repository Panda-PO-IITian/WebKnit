"""Offline URL and destination-hostname parser reusing Block 2 utilities.

Reuses ``ml.data.url_normalization.normalize_url`` and
``ml.data.domain_extraction.extract_domain_info`` directly without modifying
Block 2's offline ICANN-only PSL configuration. Adds verbatim raw-hostname
preservation and explicit userinfo (``@``) extraction for deception analysis.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from ml.data.url_normalization import (
    NormalizedURL,
    _split_netloc_conservatively,
    normalize_url,
)

_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$", re.DOTALL)
_NON_HIERARCHICAL_SCHEMES = frozenset({"mailto", "javascript", "data", "about", "tel"})


@dataclass(frozen=True)
class ParsedUrlContext:
    """Inert parsed URL context combining Block 2 normalization with raw authority detail."""

    raw_url: str
    normalized: NormalizedURL
    original_hostname: str
    userinfo: str | None
    has_userinfo: bool
    netloc_error: str | None


def _extract_raw_authority_fields(raw_url: str | None) -> tuple[str | None, str, str | None]:
    """Extract (userinfo, raw_hostname_verbatim, netloc_error) mirroring Block 2 parsing."""
    if raw_url is None or not isinstance(raw_url, str):
        return (None, "", "missing_or_non_string_url")

    stripped = raw_url.strip()
    if not stripped:
        return (None, "", "empty_url")

    candidate = stripped
    if "://" in stripped:
        scheme_candidate, remainder = stripped.split("://", 1)
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*$", scheme_candidate):
            candidate = f"{scheme_candidate.lower()}://{remainder}"
    elif stripped.startswith("//"):
        candidate = stripped
    else:
        match = _SCHEME_PREFIX_RE.match(stripped)
        if match and match.group(1).lower() in _NON_HIERARCHICAL_SCHEMES:
            return (None, "", "non_hierarchical_scheme")
        candidate = f"//{stripped}"

    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        return (None, "", f"urlsplit_error:{exc}")

    userinfo, raw_host, _port, netloc_err = _split_netloc_conservatively(parts.netloc)
    return (userinfo, raw_host, netloc_err)


def parse_url_context(raw_url: str | None) -> ParsedUrlContext:
    """Parse a submitted URL string strictly offline using Block 2 normalization."""
    safe_raw = "" if raw_url is None else (raw_url if isinstance(raw_url, str) else str(raw_url))
    normalized = normalize_url(raw_url)
    userinfo, raw_host, netloc_err = _extract_raw_authority_fields(raw_url)
    return ParsedUrlContext(
        raw_url=safe_raw,
        normalized=normalized,
        original_hostname=raw_host,
        userinfo=userinfo,
        has_userinfo=userinfo is not None,
        netloc_error=netloc_err,
    )
