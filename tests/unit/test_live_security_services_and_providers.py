"""Unit tests for Block 8 live security services (DNS, RDAP, TLS) and threat-intelligence providers.

All external queries are deterministically mocked in memory so tests never depend on external
networks, never visit live phishing URLs, and never require real API keys.
"""

from __future__ import annotations

import json
import ssl
from datetime import UTC, datetime, timedelta
from typing import Any

import dns.exception
import dns.resolver
import pytest

from backend.app.security.dns_safety import PinnedDestination
from backend.app.security.safe_http_client import SafeHTTPClient, SingleHopFetchResult
from backend.app.services.live_security.cache import BoundedTTLCache
from backend.app.services.live_security.dns_service import DNSIntelligenceService
from backend.app.services.live_security.rdap_service import RDAPIntelligenceService
from backend.app.services.live_security.schemas import DomainAgeCategory, TLSStatus
from backend.app.services.live_security.threat_intelligence import (
    GoogleWebRiskAdapter,
    PhishTankAdapter,
    ProviderLookupStatus,
    ThreatCategory,
    ThreatIntelligenceService,
    URLhausAdapter,
    evaluate_third_party_privacy_gate,
    load_provider_inventory,
)
from backend.app.services.live_security.tls_service import TLSIntelligenceService


def _always_public_dns(hostname: str, q_timeout: float, total_timeout: float) -> list[str]:
    _ = (hostname, q_timeout, total_timeout)
    return ["93.184.216.34"]


def _make_hop_result(
    pinned: PinnedDestination,
    *,
    status_code: int = 200,
    payload: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> SingleHopFetchResult:
    body = raw_body if raw_body is not None else json.dumps(payload or {}).encode("utf-8")
    return SingleHopFetchResult(
        target=pinned.target,
        pinned=pinned,
        status_code=status_code,
        headers=headers or {"content-type": "application/json"},
        body=body,
        wire_bytes_read=len(body),
        decompressed_bytes=len(body),
        latency_ms=2.0,
    )


# ===========================================================================
# 1. DNS INTELLIGENCE SERVICE TESTS
# ===========================================================================


@pytest.mark.unit
def test_dns_service_resolved_cached_nxdomain_mixed_private_and_timeout() -> None:
    """Verify resolved + TTL cache hit, NXDOMAIN, mixed restricted IP rejection, and timeout."""
    # 1. Resolved + cache hit
    call_count = 0

    def _ok_query(host: str, rdtype: str, timeout: float) -> tuple[list[str], int | None]:
        nonlocal call_count
        _ = (host, timeout)
        call_count += 1
        if rdtype == "A":
            return (["93.184.216.34"], 120)
        if rdtype == "NS":
            return (["a.iana-servers.net"], 300)
        raise dns.resolver.NoAnswer()

    cache = BoundedTTLCache(max_entries=32)
    dns_svc = DNSIntelligenceService(cache=cache, record_query_fn=_ok_query)
    res1 = dns_svc.check_url("https://example.com/")
    assert res1.status == "resolved"
    assert res1.validated_public_ips == ["93.184.216.34"]
    assert res1.from_cache is False
    ev1 = DNSIntelligenceService.to_evidence_item(res1)
    assert ev1 is not None and ev1.reason_code == "DNS_RECORDS_RESOLVED" and ev1.direction == "neutral"

    calls_before = call_count
    res2 = dns_svc.check_url("https://example.com/other-path")
    assert res2.from_cache is True
    assert call_count == calls_before

    # 2. NXDOMAIN
    def _nx_query(host: str, rdtype: str, timeout: float) -> tuple[list[str], int | None]:
        _ = (host, rdtype, timeout)
        raise dns.resolver.NXDOMAIN()

    res_nx = DNSIntelligenceService(record_query_fn=_nx_query).check_url("https://nonexistent-domain-xyz.example/")
    assert res_nx.status == "nxdomain"
    ev_nx = DNSIntelligenceService.to_evidence_item(res_nx)
    assert ev_nx is not None and ev_nx.reason_code == "DNS_NXDOMAIN" and ev_nx.direction == "neutral"

    # 3. Mixed public + private IP answer -> restricted_ip_blocked
    def _mixed_query(host: str, rdtype: str, timeout: float) -> tuple[list[str], int | None]:
        _ = (host, timeout)
        if rdtype == "A":
            return (["93.184.216.34", "192.168.1.5"], 60)
        raise dns.resolver.NoAnswer()

    res_mix = DNSIntelligenceService(record_query_fn=_mixed_query).check_url("https://mixed-dns.example/")
    assert res_mix.status == "restricted_ip_blocked"
    assert res_mix.restricted_ips_detected is True
    assert res_mix.validated_public_ips == []

    # 4. Timeout
    def _timeout_query(host: str, rdtype: str, timeout: float) -> tuple[list[str], int | None]:
        _ = (host, rdtype, timeout)
        raise dns.exception.Timeout()

    res_to = DNSIntelligenceService(record_query_fn=_timeout_query).check_url("https://slow-dns.example/")
    assert res_to.status == "timeout"


# ===========================================================================
# 2. RDAP INTELLIGENCE SERVICE TESTS (ZERO REGISTRANT PII)
# ===========================================================================


@pytest.mark.unit
def test_rdap_service_recent_established_zero_pii_404_429_and_unsupported_tld() -> None:
    """Verify IANA bootstrap, descriptive age buckets, zero registrant PII retention, 404, 429, and caching."""
    recent_date = (datetime.now(UTC) - timedelta(days=5)).isoformat()
    old_date = (datetime.now(UTC) - timedelta(days=1200)).isoformat()

    rdap_recent_payload = {
        "ldhName": "brand-new.com",
        "status": ["client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": recent_date},
            {"eventAction": "last changed", "eventDate": recent_date},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]],
            },
            {
                "roles": ["registrant"],
                "vcardArray": [
                    "vcard",
                    [
                        ["fn", {}, "text", "PRIVATE PERSON JOHN DOE"],
                        ["email", {}, "text", "john.doe.private@example.net"],
                        ["tel", {}, "text", "+1-555-0199"],
                    ],
                ],
            },
        ],
        "remarks": [{"title": "REDACTED FOR PRIVACY", "description": ["Some fields redacted."]}],
        "nameservers": [{"ldhName": "ns1.example.com"}],
    }

    rdap_old_payload = {
        "ldhName": "established.org",
        "events": [{"eventAction": "registration", "eventDate": old_date}],
        "entities": [
            {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Established Reg"]]]}
        ],
    }

    http_calls = 0

    def _rdap_hop(pinned: PinnedDestination, *args: Any) -> SingleHopFetchResult:
        nonlocal http_calls
        _ = args
        url = pinned.target.canonical_url
        http_calls += 1
        if "data.iana.org/rdap/dns.json" in url:
            return _make_hop_result(
                pinned,
                payload={
                    "services": [
                        [["com", "net"], ["https://rdap.verisign.com/com/v1/"]],
                        [["org"], ["https://rdap.publicinterestregistry.org/rdap/"]],
                    ]
                },
            )
        if url.endswith("/domain/brand-new.com"):
            return _make_hop_result(pinned, payload=rdap_recent_payload)
        if url.endswith("/domain/established.org"):
            return _make_hop_result(pinned, payload=rdap_old_payload)
        if url.endswith("/domain/missing-404.com"):
            return _make_hop_result(pinned, status_code=404, payload={})
        if url.endswith("/domain/ratelimited.com"):
            return _make_hop_result(pinned, status_code=429, payload={})
        return _make_hop_result(pinned, status_code=500, payload={})

    cache = BoundedTTLCache(max_entries=32)
    rdap_svc = RDAPIntelligenceService(
        http_client=SafeHTTPClient(address_resolver=_always_public_dns, hop_executor=_rdap_hop),
        cache=cache,
    )

    # 1. Recently registered + ZERO registrant PII leaked!
    res_new = rdap_svc.check_url("https://sub.brand-new.com/login")
    assert res_new.status == "found"
    assert res_new.queried_domain == "brand-new.com"
    assert res_new.age_category == DomainAgeCategory.RECENTLY_REGISTERED
    assert res_new.registrar == "Example Registrar Inc."
    assert res_new.privacy_redacted is True
    serialized = res_new.model_dump_json()
    assert "JOHN DOE" not in serialized
    assert "john.doe.private@example.net" not in serialized
    assert "+1-555-0199" not in serialized

    # Cache hit on repeated check for same registrable domain
    calls_before = http_calls
    res_new_cached = rdap_svc.check_url("https://other.brand-new.com/page")
    assert res_new_cached.from_cache is True
    assert http_calls == calls_before

    # 2. Long established
    res_old = rdap_svc.check_url("https://established.org/")
    assert res_old.status == "found"
    assert res_old.age_category == DomainAgeCategory.LONG_ESTABLISHED

    # 3. 404 Not Found
    res_404 = rdap_svc.check_url("https://missing-404.com/")
    assert res_404.status == "not_found"

    # 4. 429 Rate Limited
    res_429 = rdap_svc.check_url("https://ratelimited.com/")
    assert res_429.status == "rate_limited"

    # 5. Unsupported TLD
    res_tld = rdap_svc.check_url("https://example.unsupportedtldxyz/")
    assert res_tld.status == "unsupported_tld"


# ===========================================================================
# 3. TLS INTELLIGENCE SERVICE TESTS
# ===========================================================================


@pytest.mark.unit
def test_tls_service_valid_expired_mismatch_self_signed_untrusted_http_and_timeout() -> None:
    """Verify all TLS status classifications, IP-pinned SNI check, plain HTTP N/A, and caching."""
    future_str = (datetime.now(UTC) + timedelta(days=90)).strftime("%b %d %H:%M:%S %Y GMT")
    past_str = (datetime.now(UTC) - timedelta(days=30)).strftime("%b %d %H:%M:%S %Y GMT")

    # 1. Valid TLS + cache hit
    handshake_calls = 0

    def _valid_hs(pinned: PinnedDestination, timeout: float) -> tuple[str, dict[str, Any]]:
        nonlocal handshake_calls
        _ = timeout
        handshake_calls += 1
        assert pinned.pinned_ip == "93.184.216.34"
        return (
            "TLSv1.3",
            {
                "subject": ((("commonName", pinned.target.hostname),),),
                "issuer": ((("organizationName", "Let's Encrypt"), ("commonName", "R3")),),
                "subjectAltName": (("DNS", pinned.target.hostname),),
                "notBefore": past_str,
                "notAfter": future_str,
            },
        )

    cache = BoundedTTLCache(max_entries=32)
    svc_ok = TLSIntelligenceService(
        cache=cache, address_resolver=_always_public_dns, handshake_fn=_valid_hs
    )
    r_ok = svc_ok.check_url("https://valid-tls.example/login")
    assert r_ok.status == TLSStatus.VALID
    assert r_ok.tls_version == "TLSv1.3"
    assert r_ok.chain_verified is True
    assert r_ok.hostname_matched is True
    assert svc_ok.check_url("https://valid-tls.example/other").from_cache is True
    assert handshake_calls == 1

    # 2. Plain HTTP -> not_applicable
    assert svc_ok.check_url("http://plain-http.example/").status == TLSStatus.NOT_APPLICABLE

    # 3. Certificate verification error classifications
    error_cases = [
        (10, "certificate has expired", TLSStatus.EXPIRED),
        (62, "Hostname mismatch, certificate is not valid", TLSStatus.HOSTNAME_MISMATCH),
        (18, "self-signed certificate", TLSStatus.SELF_SIGNED),
        (20, "unable to get local issuer certificate", TLSStatus.UNTRUSTED_CHAIN),
    ]
    for code, msg, expected_status in error_cases:
        def _err_hs(
            pinned: PinnedDestination, timeout: float, _c: int = code, _m: str = msg
        ) -> tuple[str, dict[str, Any]]:
            _ = (pinned, timeout)
            err = ssl.SSLCertVerificationError(_c, _m)
            err.verify_code = _c
            err.verify_message = _m
            raise err

        res = TLSIntelligenceService(
            address_resolver=_always_public_dns, handshake_fn=_err_hs
        ).check_url(f"https://tls-err-{code}.example/")
        assert res.status == expected_status

    # 4. Timeout -> handshake_failed
    def _timeout_hs(pinned: PinnedDestination, timeout: float) -> tuple[str, dict[str, Any]]:
        _ = (pinned, timeout)
        raise TimeoutError("timed out")

    res_to = TLSIntelligenceService(
        address_resolver=_always_public_dns, handshake_fn=_timeout_hs
    ).check_url("https://timeout-tls.example/")
    assert res_to.status == TLSStatus.HANDSHAKE_FAILED


# ===========================================================================
# 4. THREAT INTELLIGENCE PROVIDERS, CONSENT GATE, PRIVACY GATE & REGISTRY
# ===========================================================================


@pytest.mark.unit
def test_provider_registry_metadata_and_openphish_disabled() -> None:
    """Confirm threat_intelligence_providers.json loads cleanly with zero API keys and OpenPhish disabled."""
    reg = load_provider_inventory()
    assert reg["registry_version"] == "1.0.0"
    by_id = {p["provider_id"]: p for p in reg["providers"]}
    assert set(by_id.keys()) == {"phishtank", "urlhaus", "google_webrisk", "openphish"}
    assert all(p["enabled_by_default"] is False for p in reg["providers"])
    assert by_id["openphish"]["adapter_implemented"] is False
    assert by_id["urlhaus"]["threat_categories"] == ["malware_distribution"]
    # Zero credential keys/fields may be stored in the static provider registry file
    for p in reg["providers"]:
        assert not any(k in p for k in ("api_key", "auth_key", "secret", "token", "password"))


@pytest.mark.unit
@pytest.mark.parametrize(
    ("url", "consent", "expected_allowed", "expected_status"),
    [
        ("https://example.com/page", False, False, "consent_required"),
        ("https://example.com/page", True, True, "allowed"),
        ("https://example.com/reset?token=abc123", True, False, "privacy_skipped_sensitive_url"),
        ("https://example.com/auth?password=secret", True, False, "privacy_skipped_sensitive_url"),
        ("https://example.com/app?sessionid=xyz", True, False, "privacy_skipped_sensitive_url"),
        ("https://example.com/profile?email=a@b.com", True, False, "privacy_skipped_sensitive_url"),
        ("https://example.com/cb?code=oauth_code_1", True, False, "privacy_skipped_sensitive_url"),
        ("https://example.com/jwt?x=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", True, False, "privacy_skipped_sensitive_url"),
        ("https://user:pass@example.com/login", True, False, "privacy_skipped_sensitive_url"),
    ],
)
def test_third_party_consent_and_sensitive_url_privacy_gate(
    url: str,
    consent: bool,
    expected_allowed: bool,
    expected_status: str,
) -> None:
    """Verify explicit consent gate AND sensitive query-parameter withholding (never silent stripping)."""
    decision = evaluate_third_party_privacy_gate(url, third_party_url_sharing_consent=consent)
    assert decision.allowed is expected_allowed
    assert decision.status == expected_status


@pytest.mark.unit
def test_phishtank_urlhaus_and_google_webrisk_adapters_all_states() -> None:
    """Verify verified matches, unverified/stale downgrades, malware preservation, 401/429/509, and keys."""
    future_exp = (datetime.now(UTC) + timedelta(minutes=30)).isoformat()
    past_exp = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    captured_headers: list[dict[str, str]] = []

    def _provider_hop(
        pinned: PinnedDestination,
        method: str,
        headers: dict[str, str],
        body_in: bytes | None,
        *rest: Any,
    ) -> SingleHopFetchResult:
        _ = (method, rest)
        url = pinned.target.canonical_url
        hdrs = headers or {}
        captured_headers.append(dict(hdrs))
        body_bytes = body_in or b""
        body_str = body_bytes.decode("utf-8", errors="ignore")

        if "checkurl.phishtank.com" in url:
            if "unverified-phish" in body_str:
                return _make_hop_result(
                    pinned,
                    payload={"results": {"in_database": True, "valid": True, "verified": False}},
                )
            if "verified-phish" in body_str:
                return _make_hop_result(
                    pinned,
                    payload={
                        "results": {
                            "in_database": True,
                            "valid": True,
                            "verified": True,
                            "verified_at": datetime.now(UTC).isoformat(),
                        }
                    },
                )
            if "rate-509" in body_str:
                return _make_hop_result(pinned, status_code=509, payload={})
            return _make_hop_result(pinned, payload={"results": {"in_database": False}})

        if "urlhaus-api.abuse.ch" in url:
            if "active-malware" in body_str:
                return _make_hop_result(
                    pinned,
                    payload={
                        "query_status": "ok",
                        "url_status": "online",
                        "threat": "malware_download",
                        "date_added": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
                    },
                )
            if "offline-malware" in body_str:
                return _make_hop_result(
                    pinned,
                    payload={
                        "query_status": "ok",
                        "url_status": "offline",
                        "threat": "malware_download",
                    },
                )
            if "bad-json" in body_str:
                return _make_hop_result(pinned, raw_body=b"{not valid json")
            return _make_hop_result(pinned, payload={"query_status": "no_results"})

        if "webrisk.googleapis.com" in url:
            assert "key=" not in url  # API key MUST be in header, NEVER in URL query!
            assert hdrs.get("X-Goog-Api-Key") == "FAKE_TEST_WEBRISK_KEY"
            if "active-se" in url:
                return _make_hop_result(
                    pinned,
                    payload={
                        "threat": {"threatTypes": ["SOCIAL_ENGINEERING"], "expireTime": future_exp}
                    },
                )
            if "expired-se" in url:
                return _make_hop_result(
                    pinned,
                    payload={
                        "threat": {"threatTypes": ["SOCIAL_ENGINEERING"], "expireTime": past_exp}
                    },
                )
            if "auth-403" in url:
                return _make_hop_result(pinned, status_code=403, payload={})
            return _make_hop_result(pinned, payload={})

        return _make_hop_result(pinned, status_code=404, payload={})

    mock_http = SafeHTTPClient(address_resolver=_always_public_dns, hop_executor=_provider_hop)

    # PhishTank
    pt = PhishTankAdapter(enabled=True, api_key="FAKE_PT_KEY", http_client=mock_http)
    r_pt_ok = pt.lookup_url("https://verified-phish.example/login")
    assert r_pt_ok.status == ProviderLookupStatus.MATCH
    assert r_pt_ok.authoritative_eligible is True
    assert r_pt_ok.threat_category == ThreatCategory.PHISHING

    r_pt_unv = pt.lookup_url("https://unverified-phish.example/login")
    assert r_pt_unv.status == ProviderLookupStatus.UNVERIFIED_MATCH
    assert r_pt_unv.authoritative_eligible is False

    r_pt_509 = pt.lookup_url("https://rate-509.example/")
    assert r_pt_509.status == ProviderLookupStatus.RATE_LIMITED

    # URLhaus (MUST preserve malware_distribution — never rewritten as phishing!)
    uh = URLhausAdapter(enabled=True, auth_key="FAKE_UH_KEY", http_client=mock_http)
    r_uh_ok = uh.lookup_url("https://active-malware.example/drop.exe")
    assert r_uh_ok.status == ProviderLookupStatus.MATCH
    assert r_uh_ok.authoritative_eligible is True
    assert r_uh_ok.threat_category == ThreatCategory.MALWARE_DISTRIBUTION

    r_uh_off = uh.lookup_url("https://offline-malware.example/old.exe")
    assert r_uh_off.status == ProviderLookupStatus.STALE_MATCH
    assert r_uh_off.authoritative_eligible is False

    r_uh_bad = uh.lookup_url("https://bad-json.example/")
    assert r_uh_bad.status == ProviderLookupStatus.ERROR

    # Google Cloud Web Risk v1 (future expireTime = fresh; past expireTime = downgraded stale!)
    wr = GoogleWebRiskAdapter(enabled=True, api_key="FAKE_TEST_WEBRISK_KEY", http_client=mock_http)
    svc = ThreatIntelligenceService(enabled=True, adapters=[pt, uh, wr])

    r_wr_ok = svc.check_url("https://active-se.example/signin", third_party_url_sharing_consent=True)
    assert r_wr_ok.status == "completed"
    wr_item = next(p for p in r_wr_ok.provider_results if p.provider_id == "google_webrisk")
    assert wr_item.status == "match"
    assert wr_item.authoritative_eligible is True

    r_wr_exp = svc.check_url("https://expired-se.example/signin", third_party_url_sharing_consent=True)
    wr_exp_item = next(p for p in r_wr_exp.provider_results if p.provider_id == "google_webrisk")
    assert wr_exp_item.status == "stale_match"
    assert wr_exp_item.authoritative_eligible is False

    r_wr_403 = wr.lookup_url("https://auth-403.example/")
    assert r_wr_403.status == ProviderLookupStatus.AUTH_FAILED

    # Missing credentials adapter is cleanly skipped without erroring
    uh_nokey = URLhausAdapter(enabled=True, auth_key="", http_client=mock_http)
    assert uh_nokey.missing_credentials is True
    assert uh_nokey.is_enabled is False

    # Consent denied -> ZERO provider lookups attempted!
    r_no_consent = svc.check_url("https://verified-phish.example/login", third_party_url_sharing_consent=False)
    assert r_no_consent.status == "consent_required"
    assert r_no_consent.providers_contacted == []
