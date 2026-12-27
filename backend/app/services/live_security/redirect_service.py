"""SSRF-safe manual redirect-chain analyzer using IP-pinned ``SafeHTTPClient``.

Security guarantees:
    * Automatic redirect following is strictly disabled.
    * Every redirect hop is independently validated (scheme, hostname, DNS A/AAAA,
      IP-pinning, port allowlist, loop guard, max 5 hops).
    * Immediately terminates and reports blocked private/restricted targets
      without connecting to them.
    * Treats cross-domain redirects as neutral contextual evidence rather than
      automatic phishing proof, while flagging HTTPS->HTTP downgrades, redirect
      loops, and blocked private destinations cleanly.
"""

from __future__ import annotations

from datetime import UTC, datetime

from backend.app.security.safe_http_client import SafeFetchChainResult, SafeHTTPClient
from backend.app.services.explanation_engine.evidence_models import (
    EvidenceDirection,
    EvidenceScope,
    EvidenceSourceType,
    EvidenceStatus,
    EvidenceStrength,
    NormalizedEvidenceItem,
)
from backend.app.services.live_security.schemas import RedirectCheckResult, RedirectHopSummary
from backend.app.services.live_security.timeout_policy import (
    DEFAULT_LIVE_CHECK_LIMITS,
    LiveCheckLimits,
)


class RedirectAnalysisService:
    """Manual, IP-pinned, SSRF-safe HTTP redirect-chain inspector."""

    def __init__(
        self,
        *,
        http_client: SafeHTTPClient | None = None,
        limits: LiveCheckLimits = DEFAULT_LIVE_CHECK_LIMITS,
    ) -> None:
        self._limits = limits
        self._http = http_client or SafeHTTPClient(
            dns_query_timeout=limits.dns_query_timeout_seconds,
            dns_total_timeout=limits.dns_total_timeout_seconds,
            request_timeout=limits.http_request_timeout_seconds,
            max_redirects=limits.max_redirects,
            max_wire_bytes=limits.html_max_wire_bytes,
            max_decompressed_bytes=limits.html_max_decompressed_bytes,
        )

    def check_url(self, raw_url: str) -> RedirectCheckResult:
        """Analyze HTTP redirect hops safely without reading full page bodies."""
        chain: SafeFetchChainResult = self._http.fetch_with_manual_redirects(
            raw_url,
            read_final_body=False,
            max_redirects=self._limits.max_redirects,
            total_timeout=self._limits.overall_live_scan_timeout_seconds,
        )
        return self.from_chain_result(chain)

    @staticmethod
    def from_chain_result(chain: SafeFetchChainResult) -> RedirectCheckResult:
        """Convert a ``SafeFetchChainResult`` into a public ``RedirectCheckResult``."""
        checked_at = datetime.now(UTC).isoformat()
        hop_summaries = [
            RedirectHopSummary(
                hop_index=h.hop_index,
                source_hostname=h.source_hostname,
                source_scheme=h.source_scheme,
                status_code=h.status_code,
                destination_hostname=h.destination_hostname,
                destination_scheme=h.destination_scheme,
                crossed_registrable_domain=h.crossed_registrable_domain,
                https_downgrade=h.https_downgrade,
                blocked=h.blocked,
                block_reason=h.block_reason,
                latency_ms=h.latency_ms,
            )
            for h in chain.hops
        ]

        if chain.blocked_destination:
            status = "blocked_destination"
        elif chain.redirect_loop_detected:
            status = "loop_detected"
        elif chain.redirect_limit_exceeded:
            status = "limit_exceeded"
        elif chain.ok:
            status = "completed"
        elif chain.error_code in {"HTTP_TIMEOUT", "TOTAL_TIMEOUT_EXCEEDED", "DNS_TIMEOUT"}:
            status = "timeout"
        else:
            status = "error"

        return RedirectCheckResult(
            status=status,
            original_hostname=chain.original_hostname or None,
            final_hostname=chain.final_target.hostname if chain.final_target else None,
            final_scheme=chain.final_target.scheme if chain.final_target else None,
            final_status_code=chain.final_status_code,
            redirect_count=chain.redirect_count,
            crossed_registrable_domain=chain.crossed_registrable_domain,
            https_downgrade_detected=chain.https_downgrade_detected,
            redirect_loop_detected=chain.redirect_loop_detected,
            redirect_limit_exceeded=chain.redirect_limit_exceeded,
            blocked_destination=chain.blocked_destination,
            hops=hop_summaries,
            checked_at_utc=checked_at,
            latency_ms=chain.total_latency_ms,
            error_code=chain.error_code,
            error_message=chain.error_message,
            limitations=[
                "Legitimate websites frequently redirect across domains for CDNs, localization, or sign-in flows; a cross-domain redirect alone does not prove phishing."
            ],
        )

    @staticmethod
    def to_evidence_item(result: RedirectCheckResult) -> NormalizedEvidenceItem | None:
        """Convert ``RedirectCheckResult`` into a Block 7/8 ``NormalizedEvidenceItem``."""
        if result.status == "not_requested":
            return None
        ts = result.checked_at_utc or datetime.now(UTC).isoformat()

        if result.blocked_destination or result.status == "blocked_destination":
            return NormalizedEvidenceItem(
                evidence_id="ev_live_redirect_01",
                source=EvidenceSourceType.REDIRECT_ANALYSIS,
                category="redirect_security",
                reason_code="REDIRECT_BLOCKED_RESTRICTED_TARGET",
                status=EvidenceStatus.POSITIVE,
                direction=EvidenceDirection.CONCERNING,
                strength=EvidenceStrength.MODERATE,
                scope=EvidenceScope.REDIRECT_DESTINATION,
                freshness="fresh",
                description=(
                    "A redirect attempted to route toward a private, local, or unsupported "
                    "destination, so WebKnit stopped immediately without connecting to it."
                ),
                details={
                    "original_hostname": result.original_hostname,
                    "redirect_count": result.redirect_count,
                    "error_code": result.error_code,
                },
                timestamp_utc=ts,
                source_version="redirect_service_v1",
                limitations=list(result.limitations),
            )

        if result.https_downgrade_detected:
            return NormalizedEvidenceItem(
                evidence_id="ev_live_redirect_01",
                source=EvidenceSourceType.REDIRECT_ANALYSIS,
                category="redirect_security",
                reason_code="REDIRECT_HTTPS_DOWNGRADE",
                status=EvidenceStatus.POSITIVE,
                direction=EvidenceDirection.CONCERNING,
                strength=EvidenceStrength.MODERATE,
                scope=EvidenceScope.REDIRECT_DESTINATION,
                freshness="fresh",
                description=(
                    f"This address redirected from encrypted HTTPS down to unencrypted HTTP "
                    f"(destination '{result.final_hostname}')."
                ),
                details={
                    "original_hostname": result.original_hostname,
                    "final_hostname": result.final_hostname,
                    "redirect_count": result.redirect_count,
                },
                timestamp_utc=ts,
                source_version="redirect_service_v1",
                limitations=list(result.limitations),
            )

        if result.redirect_loop_detected:
            return NormalizedEvidenceItem(
                evidence_id="ev_live_redirect_01",
                source=EvidenceSourceType.REDIRECT_ANALYSIS,
                category="redirect_security",
                reason_code="REDIRECT_LOOP_DETECTED",
                status=EvidenceStatus.POSITIVE,
                direction=EvidenceDirection.CONCERNING,
                strength=EvidenceStrength.LOW,
                scope=EvidenceScope.REDIRECT_DESTINATION,
                freshness="fresh",
                description="This address entered a redirect loop and could not reach a stable destination.",
                details={"redirect_count": result.redirect_count},
                timestamp_utc=ts,
                source_version="redirect_service_v1",
                limitations=list(result.limitations),
            )

        if result.redirect_limit_exceeded:
            return NormalizedEvidenceItem(
                evidence_id="ev_live_redirect_01",
                source=EvidenceSourceType.REDIRECT_ANALYSIS,
                category="redirect_security",
                reason_code="REDIRECT_LIMIT_EXCEEDED",
                status=EvidenceStatus.INCONCLUSIVE,
                direction=EvidenceDirection.CONCERNING,
                strength=EvidenceStrength.LOW,
                scope=EvidenceScope.REDIRECT_DESTINATION,
                freshness="fresh",
                description=(
                    f"This address exceeded WebKnit's redirect limit ({result.redirect_count} hops)."
                ),
                details={"redirect_count": result.redirect_count},
                timestamp_utc=ts,
                source_version="redirect_service_v1",
                limitations=list(result.limitations),
            )

        if result.status == "completed":
            if result.crossed_registrable_domain:
                return NormalizedEvidenceItem(
                    evidence_id="ev_live_redirect_01",
                    source=EvidenceSourceType.REDIRECT_ANALYSIS,
                    category="redirect_context",
                    reason_code="REDIRECT_CROSS_DOMAIN",
                    status=EvidenceStatus.POSITIVE,
                    direction=EvidenceDirection.NEUTRAL,
                    strength=None,
                    scope=EvidenceScope.REDIRECT_DESTINATION,
                    freshness="fresh",
                    description=(
                        f"This address redirected across {result.redirect_count} hop(s) from "
                        f"'{result.original_hostname}' to '{result.final_hostname}'."
                    ),
                    details={
                        "original_hostname": result.original_hostname,
                        "final_hostname": result.final_hostname,
                        "final_scheme": result.final_scheme,
                        "redirect_count": result.redirect_count,
                    },
                    timestamp_utc=ts,
                    source_version="redirect_service_v1",
                    limitations=list(result.limitations),
                )
            return NormalizedEvidenceItem(
                evidence_id="ev_live_redirect_01",
                source=EvidenceSourceType.REDIRECT_ANALYSIS,
                category="redirect_context",
                reason_code="REDIRECT_CHAIN_CLEAN",
                status=EvidenceStatus.NEGATIVE,
                direction=EvidenceDirection.NEUTRAL,
                strength=None,
                scope=EvidenceScope.REDIRECT_DESTINATION,
                freshness="fresh",
                description=(
                    f"Redirect inspection completed cleanly ({result.redirect_count} redirect(s), "
                    f"destination '{result.final_hostname}')."
                ),
                details={
                    "original_hostname": result.original_hostname,
                    "final_hostname": result.final_hostname,
                    "redirect_count": result.redirect_count,
                },
                timestamp_utc=ts,
                source_version="redirect_service_v1",
                limitations=list(result.limitations),
            )

        return NormalizedEvidenceItem(
            evidence_id="ev_live_redirect_01",
            source=EvidenceSourceType.REDIRECT_ANALYSIS,
            category="redirect_security",
            reason_code="REDIRECT_ERROR",
            status=EvidenceStatus.UNAVAILABLE if result.status in {"timeout", "unavailable"} else EvidenceStatus.ERROR,
            direction=EvidenceDirection.UNKNOWN,
            strength=None,
            scope=EvidenceScope.REDIRECT_DESTINATION,
            freshness="unknown",
            description=result.error_message or "Redirect-chain analysis could not be completed.",
            details={"error_code": result.error_code},
            timestamp_utc=ts,
            source_version="redirect_service_v1",
            limitations=list(result.limitations),
        )
