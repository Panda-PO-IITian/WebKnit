"""Provider-independent external threat-intelligence coordinator with consent & privacy gate."""

from __future__ import annotations

import time
from datetime import UTC, datetime

from backend.app.services.explanation_engine.evidence_models import (
    EvidenceDirection,
    EvidenceScope,
    EvidenceSourceType,
    EvidenceStatus,
    EvidenceStrength,
    NormalizedEvidenceItem,
)
from backend.app.services.live_security.cache import BoundedTTLCache, hash_cache_key
from backend.app.services.live_security.schemas import (
    ThreatIntelCheckResult,
    ThreatIntelSummaryItem,
)
from backend.app.services.live_security.threat_intelligence.base import (
    ThreatIntelProviderAdapter,
)
from backend.app.services.live_security.threat_intelligence.privacy_gate import (
    evaluate_third_party_privacy_gate,
)
from backend.app.services.live_security.threat_intelligence.provider_policy import (
    evaluate_provider_record_freshness,
)
from backend.app.services.live_security.threat_intelligence.schemas import (
    ProviderLookupStatus,
    ThreatCategory,
    ThreatIntelProviderRecord,
    ThreatMatchScope,
)
from backend.app.services.live_security.timeout_policy import (
    DEFAULT_LIVE_CHECK_LIMITS,
    LiveCheckLimits,
)


def _map_scope(scope: ThreatMatchScope) -> EvidenceScope:
    if scope == ThreatMatchScope.EXACT_URL:
        return EvidenceScope.EXACT_URL
    if scope == ThreatMatchScope.HOSTNAME:
        return EvidenceScope.HOSTNAME
    return EvidenceScope.REGISTRABLE_DOMAIN


def _record_to_summary(rec: ThreatIntelProviderRecord) -> ThreatIntelSummaryItem:
    return ThreatIntelSummaryItem(
        provider_id=rec.provider_id,
        provider_name=rec.provider_name,
        status=str(rec.status),
        match_scope=str(rec.lookup_scope),
        threat_category=str(rec.threat_category) if rec.threat_category else None,
        verified=rec.verified,
        fresh=rec.fresh,
        authoritative_eligible=rec.authoritative_eligible,
        provider_timestamp_utc=rec.provider_timestamp_utc,
        expires_at_utc=rec.expires_at_utc,
        from_cache=rec.from_cache,
        latency_ms=rec.latency_ms,
        error_code=rec.error_code,
        error_message=rec.error_message,
        limitations=list(rec.limitations),
    )


class ThreatIntelligenceService:
    """Orchestrates consent-gated, privacy-checked external threat-intelligence adapters."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        adapters: list[ThreatIntelProviderAdapter] | None = None,
        limits: LiveCheckLimits = DEFAULT_LIVE_CHECK_LIMITS,
        cache: BoundedTTLCache | None = None,
    ) -> None:
        self._enabled = enabled
        self._adapters: list[ThreatIntelProviderAdapter] = list(adapters or [])
        self._limits = limits
        self._cache = cache or BoundedTTLCache(max_entries=limits.cache_max_entries)

    def check_url(
        self,
        raw_url: str,
        *,
        third_party_url_sharing_consent: bool,
    ) -> ThreatIntelCheckResult:
        """Evaluate consent + privacy gate, then query enabled configured providers read-only."""
        t0 = time.perf_counter()
        checked_at = datetime.now(UTC).isoformat()

        # 1. Explicit consent & sensitive-parameter privacy gate BEFORE touching any provider!
        gate = evaluate_third_party_privacy_gate(
            raw_url,
            third_party_url_sharing_consent=third_party_url_sharing_consent,
        )
        if not gate.allowed or not gate.sanitized_url_for_lookup:
            return ThreatIntelCheckResult(
                status=gate.status,
                consent_granted=third_party_url_sharing_consent,
                sensitive_parameters_detected=list(gate.sensitive_parameters),
                providers_contacted=[],
                provider_results=[],
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                notice=gate.message,
            )

        # 2. Backend enablement & credentials check
        if not self._enabled:
            return ThreatIntelCheckResult(
                status="no_providers_enabled",
                consent_granted=True,
                providers_contacted=[],
                provider_results=[
                    ThreatIntelSummaryItem(
                        provider_id=adapter.provider_id,
                        provider_name=adapter.provider_name,
                        status="disabled",
                        limitations=["External threat intelligence is disabled in backend configuration."],
                    )
                    for adapter in self._adapters
                ],
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                notice=(
                    "External threat-intelligence lookups are currently disabled in backend "
                    "configuration (WEBKNIT_THREAT_INTEL_ENABLED=false)."
                ),
            )

        active_adapters = [a for a in self._adapters if a.is_enabled]
        if not active_adapters:
            statuses = [
                ThreatIntelSummaryItem(
                    provider_id=a.provider_id,
                    provider_name=a.provider_name,
                    status="missing_credentials" if a.missing_credentials else "disabled",
                    limitations=[
                        "Required backend API credentials are missing."
                        if a.missing_credentials
                        else "Provider adapter is disabled by configuration."
                    ],
                )
                for a in self._adapters
            ]
            return ThreatIntelCheckResult(
                status="no_providers_enabled",
                consent_granted=True,
                providers_contacted=[],
                provider_results=statuses,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                notice="No external threat-intelligence providers are currently enabled with valid credentials.",
            )

        lookup_target = gate.sanitized_url_for_lookup
        summaries: list[ThreatIntelSummaryItem] = []
        contacted: list[str] = []

        for adapter in self._adapters:
            if not adapter.is_enabled:
                summaries.append(
                    ThreatIntelSummaryItem(
                        provider_id=adapter.provider_id,
                        provider_name=adapter.provider_name,
                        status="missing_credentials" if adapter.missing_credentials else "disabled",
                        limitations=[
                            "Provider skipped because required backend credentials are missing."
                            if adapter.missing_credentials
                            else "Provider disabled in backend configuration."
                        ],
                    )
                )
                continue

            cache_key = hash_cache_key(f"ti:{adapter.provider_id}", lookup_target)
            cached = self._cache.get(cache_key)
            if isinstance(cached, ThreatIntelProviderRecord):
                rechecked = evaluate_provider_record_freshness(
                    cached.model_copy(update={"from_cache": True})
                )
                contacted.append(adapter.provider_id)
                summaries.append(_record_to_summary(rechecked))
                continue

            rec = evaluate_provider_record_freshness(adapter.lookup_url(lookup_target))
            contacted.append(adapter.provider_id)
            if rec.status in {
                ProviderLookupStatus.MATCH,
                ProviderLookupStatus.NO_MATCH,
                ProviderLookupStatus.STALE_MATCH,
            } and rec.cache_ttl_seconds > 0:
                self._cache.set(cache_key, rec, ttl_seconds=rec.cache_ttl_seconds)
            summaries.append(_record_to_summary(rec))

        usable = any(p.status in {"match", "no_match", "unverified_match", "stale_match"} for p in summaries)
        return ThreatIntelCheckResult(
            status="completed" if usable else "unavailable",
            consent_granted=True,
            providers_contacted=contacted,
            provider_results=summaries,
            checked_at_utc=checked_at,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            notice=f"Queried external threat-intelligence provider(s): {', '.join(contacted)}.",
        )

    @staticmethod
    def to_evidence_items(result: ThreatIntelCheckResult) -> list[NormalizedEvidenceItem]:
        """Convert ``ThreatIntelCheckResult`` into Block 7/8 ``NormalizedEvidenceItem`` list."""
        if result.status == "not_requested":
            return []
        ts = result.checked_at_utc or datetime.now(UTC).isoformat()

        if result.status == "consent_required":
            return [
                NormalizedEvidenceItem(
                    evidence_id="ev_live_ti_01",
                    source=EvidenceSourceType.THREAT_INTELLIGENCE,
                    category="privacy_consent",
                    reason_code="THREAT_INTEL_CONSENT_REQUIRED",
                    status=EvidenceStatus.NOT_REQUESTED,
                    direction=EvidenceDirection.UNKNOWN,
                    strength=None,
                    scope=EvidenceScope.EXACT_URL,
                    freshness="unknown",
                    description=result.notice
                    or "External threat-intelligence lookup skipped because third-party sharing consent was not granted.",
                    details={"consent_granted": False},
                    timestamp_utc=ts,
                    source_version="threat_intel_service_v1",
                    limitations=["External threat-intelligence providers were not contacted."],
                    privacy_notes=["URL was not transmitted to any third party."],
                )
            ]

        if result.status == "privacy_skipped_sensitive_url":
            return [
                NormalizedEvidenceItem(
                    evidence_id="ev_live_ti_01",
                    source=EvidenceSourceType.THREAT_INTELLIGENCE,
                    category="privacy_protection",
                    reason_code="THREAT_INTEL_PRIVACY_SKIPPED_SENSITIVE_URL",
                    status=EvidenceStatus.INCONCLUSIVE,
                    direction=EvidenceDirection.UNKNOWN,
                    strength=None,
                    scope=EvidenceScope.EXACT_URL,
                    freshness="unknown",
                    description=result.notice
                    or "External threat-intelligence lookup skipped to avoid leaking sensitive URL parameters.",
                    details={"sensitive_parameters": result.sensitive_parameters_detected},
                    timestamp_utc=ts,
                    source_version="threat_intel_service_v1",
                    limitations=[
                        "Remove private tokens or personal query parameters before requesting external provider lookups."
                    ],
                    privacy_notes=["Sensitive URL was withheld from third-party providers."],
                )
            ]

        if result.status == "no_providers_enabled":
            return [
                NormalizedEvidenceItem(
                    evidence_id="ev_live_ti_01",
                    source=EvidenceSourceType.THREAT_INTELLIGENCE,
                    category="provider_configuration",
                    reason_code="THREAT_INTEL_PROVIDER_DISABLED",
                    status=EvidenceStatus.UNAVAILABLE,
                    direction=EvidenceDirection.UNKNOWN,
                    strength=None,
                    scope=EvidenceScope.PROVIDER_DATABASE_RECORD,
                    freshness="unknown",
                    description=result.notice
                    or "No external threat-intelligence providers are currently enabled.",
                    details={"providers_contacted": []},
                    timestamp_utc=ts,
                    source_version="threat_intel_service_v1",
                    limitations=["Disabled providers produce no positive or negative security evidence."],
                )
            ]

        items: list[NormalizedEvidenceItem] = []
        idx = 0
        for pr in result.provider_results:
            if pr.status in {"disabled", "missing_credentials"}:
                continue
            idx += 1
            ev_id = f"ev_live_ti_{idx:02d}"
            scope = _map_scope(ThreatMatchScope(pr.match_scope or "exact_url"))

            if pr.status == "match":
                if pr.threat_category == str(ThreatCategory.MALWARE_DISTRIBUTION):
                    code = "THREAT_INTEL_MALWARE_MATCH"
                    desc = f"{pr.provider_name} currently lists this exact URL for malware distribution."
                elif pr.provider_id == "google_webrisk":
                    code = "THREAT_INTEL_WEBRISK_MATCH"
                    desc = (
                        f"{pr.provider_name} currently flags this URL under "
                        f"'{pr.threat_category or 'harmful_content'}'."
                    )
                else:
                    code = "THREAT_INTEL_PHISHING_MATCH"
                    desc = f"{pr.provider_name} reports a verified phishing match for this exact URL."

                items.append(
                    NormalizedEvidenceItem(
                        evidence_id=ev_id,
                        source=EvidenceSourceType.THREAT_INTELLIGENCE,
                        category="threat_intelligence",
                        reason_code=code,
                        status=EvidenceStatus.POSITIVE,
                        direction=EvidenceDirection.CONCERNING,
                        strength=EvidenceStrength.STRONG if pr.authoritative_eligible else EvidenceStrength.MODERATE,
                        scope=scope,
                        freshness="fresh" if pr.fresh else "stale",
                        description=desc,
                        details={
                            "provider_id": pr.provider_id,
                            "provider_name": pr.provider_name,
                            "threat_category": pr.threat_category,
                            "match_scope": pr.match_scope,
                            "verified": pr.verified,
                            "fresh": pr.fresh,
                            "authoritative": pr.authoritative_eligible,
                            "expires_at_utc": pr.expires_at_utc,
                        },
                        timestamp_utc=ts,
                        source_version=f"{pr.provider_id}_adapter_v1",
                        limitations=list(pr.limitations),
                        privacy_notes=[f"Submitted URL shared with {pr.provider_name} with user consent."],
                    )
                )
            elif pr.status in {"stale_match", "unverified_match"}:
                items.append(
                    NormalizedEvidenceItem(
                        evidence_id=ev_id,
                        source=EvidenceSourceType.THREAT_INTELLIGENCE,
                        category="threat_intelligence",
                        reason_code="THREAT_INTEL_STALE_MATCH",
                        status=EvidenceStatus.INCONCLUSIVE,
                        direction=EvidenceDirection.CONCERNING,
                        strength=EvidenceStrength.LOW,
                        scope=scope,
                        freshness="stale" if pr.status == "stale_match" else "unverified",
                        description=(
                            "The security resolver returned a blocking address for this hostname. This is an unverified signal."
                            if pr.provider_id == "cloudflare_security" else
                            f"{pr.provider_name} has a historical or unverified listing for this URL, "
                            "which is not fresh authoritative confirmation."
                        ),
                        details={
                            "provider_id": pr.provider_id,
                            "provider_name": pr.provider_name,
                            "threat_category": pr.threat_category,
                            "verified": pr.verified,
                            "fresh": False,
                            "authoritative": False,
                        },
                        timestamp_utc=ts,
                        source_version=f"{pr.provider_id}_adapter_v1",
                        limitations=list(pr.limitations),
                    )
                )
            elif pr.status == "no_match":
                items.append(
                    NormalizedEvidenceItem(
                        evidence_id=ev_id,
                        source=EvidenceSourceType.THREAT_INTELLIGENCE,
                        category="threat_intelligence",
                        reason_code="THREAT_INTEL_NO_MATCH",
                        status=EvidenceStatus.NEGATIVE,
                        direction=EvidenceDirection.NEUTRAL,
                        strength=None,
                        scope=scope,
                        freshness="cached_valid" if pr.from_cache else "fresh",
                        description="Cloudflare Security DNS returned a public address. This does not establish page safety." if pr.provider_id == "cloudflare_security" else f"No known match was found in {pr.provider_name}'s available data.",
                        details={
                            "provider_id": pr.provider_id,
                            "provider_name": pr.provider_name,
                        },
                        timestamp_utc=ts,
                        source_version=f"{pr.provider_id}_adapter_v1",
                        limitations=list(pr.limitations),
                    )
                )
            elif pr.status == "rate_limited":
                items.append(
                    NormalizedEvidenceItem(
                        evidence_id=ev_id,
                        source=EvidenceSourceType.THREAT_INTELLIGENCE,
                        category="threat_intelligence",
                        reason_code="THREAT_INTEL_RATE_LIMITED",
                        status=EvidenceStatus.UNAVAILABLE,
                        direction=EvidenceDirection.UNKNOWN,
                        strength=None,
                        scope=EvidenceScope.PROVIDER_DATABASE_RECORD,
                        freshness="unknown",
                        description=f"{pr.provider_name} lookup was rate-limited and could not complete.",
                        details={"provider_id": pr.provider_id, "error_code": pr.error_code},
                        timestamp_utc=ts,
                        source_version=f"{pr.provider_id}_adapter_v1",
                        limitations=list(pr.limitations),
                    )
                )
            else:
                items.append(
                    NormalizedEvidenceItem(
                        evidence_id=ev_id,
                        source=EvidenceSourceType.THREAT_INTELLIGENCE,
                        category="threat_intelligence",
                        reason_code="THREAT_INTEL_UNAVAILABLE",
                        status=EvidenceStatus.ERROR if pr.status in {"error", "auth_failed"} else EvidenceStatus.UNAVAILABLE,
                        direction=EvidenceDirection.UNKNOWN,
                        strength=None,
                        scope=EvidenceScope.PROVIDER_DATABASE_RECORD,
                        freshness="unknown",
                        description=pr.error_message or f"{pr.provider_name} lookup could not be completed.",
                        details={"provider_id": pr.provider_id, "status": pr.status, "error_code": pr.error_code},
                        timestamp_utc=ts,
                        source_version=f"{pr.provider_id}_adapter_v1",
                        limitations=list(pr.limitations),
                    )
                )

        return items
