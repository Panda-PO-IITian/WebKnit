"""ICANN RDAP domain registration intelligence service using official IANA bootstrap discovery.

Compliance & security rules:
    * Uses official IANA RDAP DNS bootstrap (``https://data.iana.org/rdap/dns.json``)
      — NEVER fabricates an RDAP base URL from a TLD string.
    * Enforces HTTPS-only requests through WebKnit's IP-pinned ``SafeHTTPClient``
      with strict timeouts, bounded response sizes (256 KiB), and NO arbitrary redirects.
    * Extracts only non-personal registration facts (creation/updated/expiration
      dates, registrar name, status flags, nameservers) and omits registrant PII.
    * Categorizes domain age descriptively without ever treating age alone as
      proof of phishing or proof of legitimacy.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from backend.app.security.destination_policy import (
    DestinationPolicyError,
    validate_active_destination,
)
from backend.app.security.dns_safety import DNSResolutionError, RestrictedDestinationError
from backend.app.security.response_limits import ResponseLimitExceededError
from backend.app.security.safe_http_client import SafeHTTPClient
from backend.app.services.explanation_engine.evidence_models import (
    EvidenceDirection,
    EvidenceScope,
    EvidenceSourceType,
    EvidenceStatus,
    EvidenceStrength,
    NormalizedEvidenceItem,
)
from backend.app.services.live_security.cache import BoundedTTLCache, hash_cache_key
from backend.app.services.live_security.schemas import DomainAgeCategory, RDAPCheckResult
from backend.app.services.live_security.timeout_policy import (
    DEFAULT_LIVE_CHECK_LIMITS,
    LiveCheckLimits,
)

IANA_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"

# Documented IANA-published RDAP service URLs (verified 2026-11-20) used strictly as a
# fallback map ONLY when the live IANA bootstrap JSON cannot be fetched; unknown TLDs
# cleanly report "unsupported_tld" and NEVER fabricate URLs.
_VERIFIED_IANA_BOOTSTRAP_SNAPSHOT: dict[str, str] = {
    "com": "https://rdap.verisign.com/com/v1/",
    "net": "https://rdap.verisign.com/net/v1/",
    "org": "https://rdap.publicinterestregistry.org/rdap/",
    "io": "https://rdap.identitydigital.services/rdap/",
    "dev": "https://pubapi.registry.google/rdap/",
    "app": "https://pubapi.registry.google/rdap/",
    "page": "https://pubapi.registry.google/rdap/",
    "xyz": "https://rdap.centralnic.com/xyz/",
    "info": "https://rdap.identitydigital.services/rdap/",
    "in": "https://rdap.nixiregistry.in/rdap/",
    "uk": "https://rdap.nominet.uk/uk/",
    "co": "https://rdap.registry.co/rdap/",
    "ai": "https://rdap.identitydigital.services/rdap/",
    "gov": "https://rdap.nic.gov/rdap/",
    "edu": "https://rdap.educause.edu/",
}


def classify_domain_age(creation_dt: datetime | None, *, now_utc: datetime | None = None) -> tuple[int | None, DomainAgeCategory]:
    """Classify domain registration age into transparent descriptive buckets."""
    if creation_dt is None:
        return (None, DomainAgeCategory.UNKNOWN)
    ref_now = now_utc or datetime.now(UTC)
    if creation_dt.tzinfo is None:
        creation_dt = creation_dt.replace(tzinfo=UTC)
    delta_days = max(0, (ref_now - creation_dt).days)
    if delta_days < 30:
        return (delta_days, DomainAgeCategory.RECENTLY_REGISTERED)
    if delta_days < 180:
        return (delta_days, DomainAgeCategory.MODERATELY_NEW)
    if delta_days < 730:
        return (delta_days, DomainAgeCategory.ESTABLISHED)
    return (delta_days, DomainAgeCategory.LONG_ESTABLISHED)


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _extract_registrar_name(payload: dict[str, Any]) -> str | None:
    """Extract only the registrar organisation name from RDAP entities (zero personal PII)."""
    for entity in payload.get("entities", []) or []:
        if not isinstance(entity, dict):
            continue
        roles = [str(r).lower() for r in (entity.get("roles") or [])]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() == "fn":
                    val = str(prop[3]).strip()
                    if val:
                        return val[:128]
        handle = entity.get("handle")
        if isinstance(handle, str) and handle.strip():
            return handle.strip()[:128]
    return None


def _detect_privacy_redaction(payload: dict[str, Any]) -> bool:
    notices_text = json.dumps(payload.get("notices", []) + payload.get("remarks", [])).lower()
    if "redact" in notices_text or "privacy" in notices_text or "gdpr" in notices_text:
        return True
    for entity in payload.get("entities", []) or []:
        if isinstance(entity, dict):
            remarks = json.dumps(entity.get("remarks", [])).lower()
            if "redact" in remarks:
                return True
    return False


class RDAPIntelligenceService:
    """Bounded, HTTPS-only ICANN RDAP lookup service with official IANA bootstrap discovery."""

    def __init__(
        self,
        *,
        http_client: SafeHTTPClient | None = None,
        limits: LiveCheckLimits = DEFAULT_LIVE_CHECK_LIMITS,
        cache: BoundedTTLCache | None = None,
        bootstrap_map: dict[str, str] | None = None,
    ) -> None:
        self._limits = limits
        self._http = http_client or SafeHTTPClient(
            dns_query_timeout=limits.dns_query_timeout_seconds,
            dns_total_timeout=limits.dns_total_timeout_seconds,
            request_timeout=limits.rdap_timeout_seconds,
            max_wire_bytes=limits.rdap_max_response_bytes,
            max_decompressed_bytes=limits.rdap_max_response_bytes,
        )
        self._cache = cache or BoundedTTLCache(max_entries=limits.cache_max_entries)
        self._explicit_bootstrap_map = bootstrap_map

    def _resolve_rdap_base_url(self, tld: str) -> str | None:
        """Discover the authoritative HTTPS RDAP base URL for ``tld`` via IANA bootstrap."""
        norm_tld = tld.strip().lower().lstrip(".")
        if not norm_tld:
            return None

        if self._explicit_bootstrap_map is not None:
            return self._explicit_bootstrap_map.get(norm_tld)

        cached_map = self._cache.get("rdap_iana_bootstrap")
        if isinstance(cached_map, dict):
            return cached_map.get(norm_tld)

        # Fetch official IANA RDAP DNS bootstrap JSON via SSRF-safe HTTPS client
        mapping: dict[str, str] = {}
        try:
            resp = self._http.fetch_single_url(
                IANA_RDAP_BOOTSTRAP_URL,
                method="GET",
                headers={"Accept": "application/json"},
                read_body=True,
                require_https=True,
                timeout=self._limits.rdap_timeout_seconds,
                max_wire_bytes=self._limits.rdap_max_response_bytes,
                max_decompressed_bytes=self._limits.rdap_max_response_bytes,
            )
            if resp.status_code == 200:
                doc = json.loads(resp.body.decode("utf-8", errors="replace"))
                for service_entry in doc.get("services", []):
                    if not isinstance(service_entry, list) or len(service_entry) < 2:
                        continue
                    tlds, urls = service_entry[0], service_entry[1]
                    https_url = next(
                        (u for u in urls if isinstance(u, str) and u.lower().startswith("https://")),
                        None,
                    )
                    if https_url:
                        for item in tlds:
                            if isinstance(item, str):
                                mapping[item.strip().lower()] = https_url.rstrip("/") + "/"
        except Exception:
            # Fall back strictly to documented IANA snapshot for known TLDs (never fabricates URLs)
            mapping = dict(_VERIFIED_IANA_BOOTSTRAP_SNAPSHOT)

        if not mapping:
            mapping = dict(_VERIFIED_IANA_BOOTSTRAP_SNAPSHOT)

        self._cache.set("rdap_iana_bootstrap", mapping, ttl_seconds=self._limits.rdap_cache_ttl_seconds)
        return mapping.get(norm_tld)

    def check_url(self, raw_url: str) -> RDAPCheckResult:
        """Query RDAP registration metadata for the registrable domain of ``raw_url``."""
        t0 = time.perf_counter()
        checked_at = datetime.now(UTC).isoformat()

        try:
            target = validate_active_destination(raw_url)
        except DestinationPolicyError as exc:
            return RDAPCheckResult(
                status="unavailable",
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code=exc.reason_code,
                error_message=exc.message,
                limitations=["Destination failed SSRF destination policy prior to RDAP lookup."],
            )

        if target.is_ip_literal:
            return RDAPCheckResult(
                status="not_applicable",
                queried_domain=target.hostname,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                limitations=["Domain RDAP lookup does not apply to numeric IP literal URLs."],
            )

        reg_domain = target.registrable_domain.strip().lower()
        if not reg_domain or "." not in reg_domain:
            return RDAPCheckResult(
                status="unsupported_tld",
                queried_domain=target.hostname,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                limitations=["Domain lacks a recognized public suffix in IANA RDAP bootstrap."],
            )

        cache_key = hash_cache_key("rdap", reg_domain)
        cached = self._cache.get(cache_key)
        if isinstance(cached, RDAPCheckResult):
            return cached.model_copy(
                update={
                    "from_cache": True,
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }
            )

        tld = reg_domain.rsplit(".", 1)[-1]
        base_url = self._resolve_rdap_base_url(tld)
        if not base_url:
            return RDAPCheckResult(
                status="unsupported_tld",
                queried_domain=reg_domain,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                limitations=[
                    f"No authoritative HTTPS RDAP endpoint was found in IANA bootstrap for '.{tld}'."
                ],
            )

        query_url = f"{base_url.rstrip('/')}/domain/{quote(reg_domain, safe='.')}"
        try:
            rdap_target = validate_active_destination(query_url, require_https=True)
            resp = self._http.fetch_single_url(
                query_url,
                method="GET",
                headers={"Accept": "application/rdap+json, application/json"},
                read_body=True,
                require_https=True,
                timeout=self._limits.rdap_timeout_seconds,
                max_wire_bytes=self._limits.rdap_max_response_bytes,
                max_decompressed_bytes=self._limits.rdap_max_response_bytes,
            )
        except (DestinationPolicyError, RestrictedDestinationError) as exc:
            return RDAPCheckResult(
                status="provider_error",
                queried_domain=reg_domain,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code=exc.reason_code,
                error_message="RDAP service endpoint failed HTTPS/SSRF destination validation.",
                limitations=["Untrusted or non-public RDAP endpoints are blocked."],
            )
        except (DNSResolutionError, TimeoutError):
            return RDAPCheckResult(
                status="timeout",
                queried_domain=reg_domain,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code="RDAP_TIMEOUT",
                error_message="RDAP registration lookup timed out.",
                limitations=["An unavailable or timed-out RDAP lookup is not a clean registration record."],
            )
        except ResponseLimitExceededError as exc:
            return RDAPCheckResult(
                status="provider_error",
                queried_domain=reg_domain,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code=exc.reason_code,
                error_message="RDAP response exceeded bounded byte limits.",
            )
        except Exception as exc:
            is_timeout = "timeout" in type(exc).__name__.lower()
            return RDAPCheckResult(
                status="timeout" if is_timeout else "unavailable",
                queried_domain=reg_domain,
                checked_at_utc=checked_at,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error_code="RDAP_TIMEOUT" if is_timeout else "RDAP_UNAVAILABLE",
                error_message=f"RDAP lookup could not be completed ({type(exc).__name__}).",
                limitations=["Unavailable RDAP data never proves a domain is safe or malicious."],
            )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if resp.status_code == 404:
            result = RDAPCheckResult(
                status="not_found",
                queried_domain=reg_domain,
                rdap_endpoint_host=rdap_target.hostname,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                limitations=["Domain was not found in the authoritative RDAP service."],
            )
            self._cache.set(cache_key, result, ttl_seconds=300)
            return result

        if resp.status_code == 429:
            return RDAPCheckResult(
                status="rate_limited",
                queried_domain=reg_domain,
                rdap_endpoint_host=rdap_target.hostname,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code="RDAP_RATE_LIMITED",
                error_message="RDAP registry rate-limited the query.",
                limitations=["Rate-limited RDAP responses do not indicate registration status."],
            )

        if resp.status_code != 200:
            return RDAPCheckResult(
                status="provider_error",
                queried_domain=reg_domain,
                rdap_endpoint_host=rdap_target.hostname,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code=f"RDAP_HTTP_{resp.status_code}",
                error_message=f"RDAP service returned unexpected HTTP {resp.status_code}.",
                limitations=["RDAP HTTP errors do not prove domain legitimacy or maliciousness."],
            )

        try:
            payload = json.loads(resp.body.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return RDAPCheckResult(
                status="provider_error",
                queried_domain=reg_domain,
                rdap_endpoint_host=rdap_target.hostname,
                checked_at_utc=checked_at,
                latency_ms=latency_ms,
                error_code="RDAP_MALFORMED_JSON",
                error_message="RDAP service returned malformed JSON.",
            )

        creation_dt: datetime | None = None
        updated_dt: datetime | None = None
        expiration_dt: datetime | None = None

        for event in payload.get("events", []) or []:
            if not isinstance(event, dict):
                continue
            action = str(event.get("eventAction", "")).lower()
            ev_dt = _parse_iso_dt(event.get("eventDate"))
            if ev_dt is None:
                continue
            if action == "registration" and creation_dt is None:
                creation_dt = ev_dt
            elif action in {"last changed", "last update of rdap database"} and updated_dt is None:
                updated_dt = ev_dt
            elif action == "expiration" and expiration_dt is None:
                expiration_dt = ev_dt

        age_days, age_cat = classify_domain_age(creation_dt)
        registrar = _extract_registrar_name(payload)
        statuses = [str(s) for s in (payload.get("status") or []) if isinstance(s, str)][:10]
        nameservers = [
            str(ns.get("ldhName")).lower()
            for ns in (payload.get("nameservers") or [])
            if isinstance(ns, dict) and ns.get("ldhName")
        ][:10]
        privacy_redacted = _detect_privacy_redaction(payload)

        result = RDAPCheckResult(
            status="found",
            queried_domain=reg_domain,
            rdap_endpoint_host=rdap_target.hostname,
            creation_date_utc=creation_dt.isoformat() if creation_dt else None,
            last_updated_utc=updated_dt.isoformat() if updated_dt else None,
            expiration_date_utc=expiration_dt.isoformat() if expiration_dt else None,
            domain_age_days=age_days,
            age_category=age_cat,
            registrar=registrar,
            registration_statuses=statuses,
            nameservers=nameservers,
            privacy_redacted=privacy_redacted,
            checked_at_utc=checked_at,
            latency_ms=latency_ms,
            limitations=[
                "A newly registered domain is not automatically malicious, and an older domain is not automatically safe.",
                "Privacy-redacted registrant fields are standard under modern data-protection policies and are not suspicious.",
            ],
        )
        self._cache.set(cache_key, result, ttl_seconds=self._limits.rdap_cache_ttl_seconds)
        return result

    @staticmethod
    def to_evidence_item(result: RDAPCheckResult) -> NormalizedEvidenceItem | None:
        """Convert ``RDAPCheckResult`` into a Block 7/8 ``NormalizedEvidenceItem``."""
        if result.status == "not_requested":
            return None
        ts = result.checked_at_utc or datetime.now(UTC).isoformat()

        if result.status == "found":
            if result.age_category == DomainAgeCategory.RECENTLY_REGISTERED:
                return NormalizedEvidenceItem(
                    evidence_id="ev_live_rdap_01",
                    source=EvidenceSourceType.RDAP,
                    category="domain_registration",
                    reason_code="RDAP_RECENTLY_REGISTERED",
                    status=EvidenceStatus.POSITIVE,
                    direction=EvidenceDirection.CONCERNING,
                    strength=EvidenceStrength.LOW,
                    scope=EvidenceScope.REGISTRABLE_DOMAIN,
                    freshness="cached_valid" if result.from_cache else "fresh",
                    description=(
                        f"Registration records indicate '{result.queried_domain}' was created "
                        f"recently ({result.domain_age_days} days ago)."
                    ),
                    details={
                        "queried_domain": result.queried_domain,
                        "domain_age_days": result.domain_age_days,
                        "age_category": str(result.age_category),
                        "registrar": result.registrar,
                        "creation_date_utc": result.creation_date_utc,
                    },
                    timestamp_utc=ts,
                    source_version="rdap_service_v1",
                    limitations=list(result.limitations),
                )

            if result.age_category == DomainAgeCategory.LONG_ESTABLISHED:
                return NormalizedEvidenceItem(
                    evidence_id="ev_live_rdap_01",
                    source=EvidenceSourceType.RDAP,
                    category="domain_registration",
                    reason_code="RDAP_LONG_ESTABLISHED_DOMAIN",
                    status=EvidenceStatus.POSITIVE,
                    direction=EvidenceDirection.NEUTRAL,
                    strength=None,
                    scope=EvidenceScope.REGISTRABLE_DOMAIN,
                    freshness="cached_valid" if result.from_cache else "fresh",
                    description=(
                        f"Registration records show '{result.queried_domain}' has been registered "
                        f"for {result.domain_age_days} days."
                    ),
                    details={
                        "queried_domain": result.queried_domain,
                        "domain_age_days": result.domain_age_days,
                        "age_category": str(result.age_category),
                        "registrar": result.registrar,
                    },
                    timestamp_utc=ts,
                    source_version="rdap_service_v1",
                    limitations=list(result.limitations),
                )

            code = (
                "RDAP_ESTABLISHED_DOMAIN"
                if result.domain_age_days is not None
                else "RDAP_UNKNOWN_AGE"
            )
            return NormalizedEvidenceItem(
                evidence_id="ev_live_rdap_01",
                source=EvidenceSourceType.RDAP,
                category="domain_registration",
                reason_code=code,
                status=EvidenceStatus.POSITIVE if result.domain_age_days is not None else EvidenceStatus.INCONCLUSIVE,
                direction=EvidenceDirection.NEUTRAL,
                strength=None,
                scope=EvidenceScope.REGISTRABLE_DOMAIN,
                freshness="cached_valid" if result.from_cache else "fresh",
                description=(
                    f"Registration records were retrieved for '{result.queried_domain}'"
                    + (
                        f" (registered {result.domain_age_days} days ago)."
                        if result.domain_age_days is not None
                        else ", though no creation date was disclosed."
                    )
                ),
                details={
                    "queried_domain": result.queried_domain,
                    "domain_age_days": result.domain_age_days,
                    "age_category": str(result.age_category),
                    "registrar": result.registrar,
                },
                timestamp_utc=ts,
                source_version="rdap_service_v1",
                limitations=list(result.limitations),
            )

        if result.status == "not_found":
            return NormalizedEvidenceItem(
                evidence_id="ev_live_rdap_01",
                source=EvidenceSourceType.RDAP,
                category="domain_registration",
                reason_code="RDAP_NOT_FOUND",
                status=EvidenceStatus.NEGATIVE,
                direction=EvidenceDirection.NEUTRAL,
                strength=None,
                scope=EvidenceScope.REGISTRABLE_DOMAIN,
                freshness="fresh",
                description=f"No registration record was found in RDAP for '{result.queried_domain}'.",
                details={"queried_domain": result.queried_domain},
                timestamp_utc=ts,
                source_version="rdap_service_v1",
                limitations=list(result.limitations),
            )

        code = "RDAP_UNSUPPORTED_TLD" if result.status == "unsupported_tld" else "RDAP_UNAVAILABLE"
        return NormalizedEvidenceItem(
            evidence_id="ev_live_rdap_01",
            source=EvidenceSourceType.RDAP,
            category="domain_registration",
            reason_code=code,
            status=EvidenceStatus.UNAVAILABLE,
            direction=EvidenceDirection.UNKNOWN,
            strength=None,
            scope=EvidenceScope.REGISTRABLE_DOMAIN,
            freshness="unknown",
            description=result.error_message or "Domain registration details could not be retrieved from RDAP.",
            details={"status": result.status, "error_code": result.error_code},
            timestamp_utc=ts,
            source_version="rdap_service_v1",
            limitations=list(result.limitations),
        )
