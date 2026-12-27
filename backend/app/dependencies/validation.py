"""Reusable request-level URL and pagination validation dependencies."""

from __future__ import annotations

import re

from backend.app.core.exceptions import ErrorCode, WebKnitAPIError

_EXPLICIT_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$", re.DOTALL)
_SUPPORTED_SCHEMES = frozenset({"http", "https"})
_FORBIDDEN_SCHEMES = frozenset(
    {
        "javascript",
        "data",
        "file",
        "vbscript",
        "blob",
        "about",
        "mailto",
        "tel",
        "ftp",
        "ftps",
        "ssh",
        "chrome",
        "view-source",
    }
)


def validate_domain_analyze_input(raw_url: str, *, max_url_length: int) -> str:
    """Validate basic string safety/scheme bounds for ``POST /api/v1/domain/analyze``.

    Permits malformed DNS/IDNA hostnames to reach ``DomainIntelligenceService`` so
    it can return its explicit ``analysis_status='invalid_input'`` contract cleanly,
    while still rejecting empty strings, overlong strings, and forbidden schemes.
    """
    stripped = raw_url.strip()
    if not stripped:
        raise WebKnitAPIError(
            ErrorCode.INVALID_URL,
            "URL must not be empty or whitespace only.",
            status_code=400,
        )
    if len(stripped) > max_url_length:
        raise WebKnitAPIError(
            ErrorCode.URL_TOO_LONG,
            f"URL exceeds maximum permitted length of {max_url_length} characters.",
            status_code=400,
            details={"max_url_length": max_url_length, "received_length": len(stripped)},
        )
    if "://" in stripped:
        scheme = stripped.split("://", 1)[0].lower()
        if scheme not in _SUPPORTED_SCHEMES:
            raise WebKnitAPIError(
                ErrorCode.UNSUPPORTED_SCHEME,
                f"Unsupported URL scheme '{scheme}://'. Only HTTP and HTTPS URLs are supported.",
                status_code=400,
                details={"scheme": scheme},
            )
    else:
        match = _EXPLICIT_SCHEME_RE.match(stripped)
        if match:
            prefix = match.group(1).lower()
            remainder = match.group(2)
            if prefix in _FORBIDDEN_SCHEMES or (
                "." not in prefix and not re.match(r"^\d{1,5}(?:[/?#]|$)", remainder)
            ):
                raise WebKnitAPIError(
                    ErrorCode.UNSUPPORTED_SCHEME,
                    f"Unsupported URL scheme '{prefix}:'. Only HTTP and HTTPS URLs are supported.",
                    status_code=400,
                    details={"scheme": prefix},
                )
    return raw_url
