"""Freshness, expiry, and authoritative-match eligibility rules for external threat providers.

Ensures that:
    * Stale or expired matches are downgraded to ``STALE_MATCH`` and NEVER
      counted as fresh authoritative evidence for ``likely_malicious``.
    * Unverified community submissions remain ``UNVERIFIED_MATCH`` and NEVER
      independently trigger ``likely_malicious``.
    * No-match, error, timeout, auth failure, and rate-limited results NEVER
      produce positive safety or malicious claims.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from backend.app.services.live_security.threat_intelligence.schemas import (
    ProviderLookupStatus,
    ThreatIntelProviderRecord,
    ThreatMatchScope,
)

MAX_FRESH_AGE_DAYS = 30


def _parse_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.strip().replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def evaluate_provider_record_freshness(
    record: ThreatIntelProviderRecord,
    *,
    now_utc: datetime | None = None,
    max_age_days: int = MAX_FRESH_AGE_DAYS,
) -> ThreatIntelProviderRecord:
    """Apply uniform freshness, expiry, and authoritative-eligibility rules to one provider hit."""
    if record.status != ProviderLookupStatus.MATCH:
        return record.model_copy(update={"authoritative_eligible": False})

    ref_now = now_utc or datetime.now(UTC)

    # 1. Explicit provider expiration check (e.g., Google Web Risk expireTime)
    exp_dt = _parse_utc(record.expires_at_utc)
    if exp_dt is not None and exp_dt <= ref_now:
        return record.model_copy(
            update={
                "status": ProviderLookupStatus.STALE_MATCH,
                "fresh": False,
                "authoritative_eligible": False,
                "limitations": list(record.limitations)
                + ["Provider listing has expired and is treated as stale rather than active confirmation."],
            }
        )

    # 2. Age-based freshness check when provider timestamp is supplied
    prov_dt = _parse_utc(record.provider_timestamp_utc)
    if prov_dt is not None and (ref_now - prov_dt) > timedelta(days=max_age_days):
        return record.model_copy(
            update={
                "status": ProviderLookupStatus.STALE_MATCH,
                "fresh": False,
                "authoritative_eligible": False,
                "limitations": list(record.limitations)
                + [
                    f"Provider listing is older than {max_age_days} days and is treated as stale historical context."
                ],
            }
        )

    # 3. Unverified community submission cannot trigger likely_malicious
    if record.verified is False:
        return record.model_copy(
            update={
                "status": ProviderLookupStatus.UNVERIFIED_MATCH,
                "fresh": True if record.fresh is None else record.fresh,
                "authoritative_eligible": False,
                "limitations": list(record.limitations)
                + ["Submission is not yet verified by the provider and cannot justify a likely_malicious verdict."],
            }
        )

    is_fresh = True if record.fresh is None else bool(record.fresh)
    eligible = (
        is_fresh
        and record.verified is True
        and record.lookup_scope == ThreatMatchScope.EXACT_URL
    )
    return record.model_copy(
        update={
            "fresh": is_fresh,
            "authoritative_eligible": eligible,
        }
    )
