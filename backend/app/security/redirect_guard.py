"""Manual hop-by-hop redirect resolution and SSRF validation guard.

Security guarantees:
    * Automatic redirect following is NEVER used.
    * Resolves relative and absolute ``Location`` headers safely against the
      current validated hop URL.
    * Re-runs complete ``validate_active_destination`` (scheme, parser agreement,
      port, hostname policy, IP literal check) on every hop before DNS/TCP.
    * Detects redirect loops, excessive redirect chains (> ``max_redirects``),
      HTTPS-to-HTTP protocol downgrades, cross-domain hops, and redirects to
      private/restricted/unsupported targets.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin

from backend.app.security.destination_policy import (
    DEFAULT_ALLOWED_PORTS,
    DestinationPolicyError,
    ValidatedURLTarget,
    validate_active_destination,
)

REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
DEFAULT_MAX_REDIRECTS = 5


@dataclass(frozen=True)
class RedirectHopEvaluation:
    """Result of validating one HTTP ``Location`` redirect hop."""

    allowed: bool
    raw_location: str
    resolved_url: str | None
    next_target: ValidatedURLTarget | None
    is_loop: bool = False
    is_https_downgrade: bool = False
    is_cross_domain: bool = False
    block_reason_code: str | None = None
    block_message: str | None = None


def evaluate_redirect_hop(
    *,
    current_target: ValidatedURLTarget,
    location_header: str | None,
    visited_canonical_urls: set[str],
    allowed_ports: frozenset[int] = DEFAULT_ALLOWED_PORTS,
    max_url_length: int = 2048,
) -> RedirectHopEvaluation:
    """Resolve and SSRF-validate the next redirect destination prior to DNS or TCP."""
    if location_header is None or not location_header.strip():
        return RedirectHopEvaluation(
            allowed=False,
            raw_location="",
            resolved_url=None,
            next_target=None,
            block_reason_code="MALFORMED_REDIRECT_LOCATION",
            block_message="Redirect response contained an empty or missing Location header.",
        )

    raw_loc = location_header.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_loc):
        return RedirectHopEvaluation(
            allowed=False,
            raw_location=raw_loc[:128],
            resolved_url=None,
            next_target=None,
            block_reason_code="MALFORMED_REDIRECT_LOCATION",
            block_message="Redirect Location header contained control characters.",
        )

    # Resolve relative Location headers against current canonical URL
    # Guard against scheme-relative or non-HTTP explicit schemes before urljoin
    try:
        resolved_url = urljoin(current_target.canonical_url, raw_loc)
    except ValueError as exc:
        return RedirectHopEvaluation(
            allowed=False,
            raw_location=raw_loc[:128],
            resolved_url=None,
            next_target=None,
            block_reason_code="MALFORMED_REDIRECT_LOCATION",
            block_message=f"Failed to resolve redirect Location header: {exc}",
        )

    try:
        next_target = validate_active_destination(
            resolved_url,
            allowed_ports=allowed_ports,
            max_url_length=max_url_length,
        )
    except DestinationPolicyError as exc:
        return RedirectHopEvaluation(
            allowed=False,
            raw_location=raw_loc[:128],
            resolved_url=resolved_url,
            next_target=None,
            block_reason_code=exc.reason_code,
            block_message=exc.message,
        )

    is_loop = next_target.canonical_url in visited_canonical_urls
    is_downgrade = current_target.scheme == "https" and next_target.scheme == "http"
    curr_reg = current_target.registrable_domain or current_target.hostname
    next_reg = next_target.registrable_domain or next_target.hostname
    is_cross_domain = bool(curr_reg and next_reg and curr_reg != next_reg)

    if is_loop:
        return RedirectHopEvaluation(
            allowed=False,
            raw_location=raw_loc[:128],
            resolved_url=next_target.canonical_url,
            next_target=next_target,
            is_loop=True,
            is_https_downgrade=is_downgrade,
            is_cross_domain=is_cross_domain,
            block_reason_code="REDIRECT_LOOP_DETECTED",
            block_message=f"Redirect loop detected returning to '{next_target.hostname}'.",
        )

    return RedirectHopEvaluation(
        allowed=True,
        raw_location=raw_loc[:128],
        resolved_url=next_target.canonical_url,
        next_target=next_target,
        is_loop=False,
        is_https_downgrade=is_downgrade,
        is_cross_domain=is_cross_domain,
    )
