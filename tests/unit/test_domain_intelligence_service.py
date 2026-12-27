"""Comprehensive offline unit tests for WebKnit Block 5 Domain Intelligence Service.

Covers Sections 15.2–15.5 & Section 16 of Block 5:
    * Official domain matching (exact, subdomain, .bank.in, ports, trailing dot, case, policy)
    * False-positive safeguards (paths, queries, unrelated words, short aliases, generic English,
      legitimate non-Latin IDNs)
    * Lookalike & typosquatting detection (missing, repeated, substitution, hyphen, transposition,
      deceptive subdomains, deceptive '@' userinfo, security-keyword stuffing)
    * IDN / Punycode / UTS #39 confusable detection (mixed-script, whole-script, malformed IDNA)
    * Shared-hosting & multi-tenant classification (official provider root vs user tenant vs custom)
    * Strict offline enforcement (zero network / DNS calls) and synchronous latency bounds
"""

from __future__ import annotations

import socket
import time

import pytest
import requests

from backend.app.services.domain_intelligence import (
    AnalysisStatus,
    ContentTrust,
    DomainIntelligenceService,
    EvidenceCategory,
    HostingClassification,
    analyze_url,
)


@pytest.fixture(scope="module")
def service() -> DomainIntelligenceService:
    return DomainIntelligenceService()


# ---------------------------------------------------------------------------
# 15.2 Official-Domain Tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize(
    ("url", "expected_brand", "expected_category", "expected_match_type"),
    [
        ("https://paypal.com/", "paypal", EvidenceCategory.BRAND_EXACT_MATCH, "exact_domain"),
        ("https://www.paypal.com/login", "paypal", EvidenceCategory.BRAND_OFFICIAL_SUBDOMAIN_MATCH, "official_subdomain"),
        ("https://PAYPAL.COM.:443/account", "paypal", EvidenceCategory.BRAND_EXACT_MATCH, "exact_domain"),
        ("https://accounts.google.com/signin", "google", EvidenceCategory.BRAND_OFFICIAL_SUBDOMAIN_MATCH, "official_subdomain"),
        ("https://login.microsoftonline.com/common", "microsoft", EvidenceCategory.BRAND_OFFICIAL_SUBDOMAIN_MATCH, "official_subdomain"),
        ("https://www.amazon.in/dp/B000", "amazon", EvidenceCategory.BRAND_OFFICIAL_SUBDOMAIN_MATCH, "official_subdomain"),
        ("https://console.aws.amazon.com/s3", "amazon", EvidenceCategory.BRAND_OFFICIAL_SUBDOMAIN_MATCH, "official_subdomain"),
        ("https://github.com/torvalds/linux", "github", EvidenceCategory.BRAND_EXACT_MATCH, "exact_domain"),
        ("https://sbi.bank.in/", "sbi", EvidenceCategory.BRAND_EXACT_MATCH, "exact_domain"),
        ("https://onlinesbi.sbi.bank.in/retail", "sbi", EvidenceCategory.BRAND_OFFICIAL_SUBDOMAIN_MATCH, "official_subdomain"),
        ("https://www.hdfc.bank.in/personal", "hdfc_bank", EvidenceCategory.BRAND_OFFICIAL_SUBDOMAIN_MATCH, "official_subdomain"),
        ("https://www.bhimupi.org.in/", "npci", EvidenceCategory.BRAND_OFFICIAL_SUBDOMAIN_MATCH, "official_subdomain"),
        ("https://myaadhaar.uidai.gov.in/", "uidai", EvidenceCategory.BRAND_OFFICIAL_SUBDOMAIN_MATCH, "official_subdomain"),
        ("https://www.paypal.me/johndoe", "paypal", EvidenceCategory.BRAND_OFFICIAL_SUBDOMAIN_MATCH, "official_www_subdomain"),
    ],
)
def test_official_domain_and_subdomain_matching(
    service: DomainIntelligenceService,
    url: str,
    expected_brand: str,
    expected_category: EvidenceCategory,
    expected_match_type: str,
) -> None:
    res = service.analyze(url)
    assert res.analysis_status == AnalysisStatus.VERIFIED
    assert res.official_domain.status == AnalysisStatus.VERIFIED
    assert res.official_domain.brand_id == expected_brand
    assert res.official_domain.evidence_category == expected_category
    assert res.official_domain.match_type == expected_match_type
    assert res.official_domain.verified_domain_does_not_imply_page_safety is True
    assert res.official_domain.source_url is not None and res.official_domain.source_url.startswith("https://")
    assert res.metadata.offline_only is True
    assert res.metadata.contains_final_verdict is False
    # Verified official domains must short-circuit fuzzy lookalike checks
    assert res.brand_analysis.possible_impersonations == []
    assert res.brand_analysis.possible_lookalikes == []


@pytest.mark.unit
def test_exact_and_www_policy_blocks_arbitrary_subdomains(service: DomainIntelligenceService) -> None:
    """paypal.me uses exact_and_www policy; arbitrary subdomains must not match as official."""
    res = service.analyze("https://spoof.paypal.me/pay")
    assert res.official_domain.status == AnalysisStatus.NOT_VERIFIED
    assert res.official_domain.brand_id is None


@pytest.mark.unit
def test_invalid_suffix_extension_and_misleading_domain_do_not_match(
    service: DomainIntelligenceService,
) -> None:
    """paypal.com.attacker.example and notpaypal.com must NEVER match paypal.com."""
    r1 = service.analyze("https://paypal.com.attacker.example/login")
    assert r1.official_domain.status == AnalysisStatus.NOT_VERIFIED
    assert r1.domain_analysis.ascii_hostname == "paypal.com.attacker.example"
    assert r1.primary_evidence_category == EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION
    assert any(
        c.brand_id == "paypal" and c.reason_code == "OFFICIAL_DOMAIN_EMBEDDED_IN_HOSTNAME"
        for c in r1.brand_analysis.possible_impersonations
    )

    r2 = service.analyze("https://notpaypal.example/")
    assert r2.official_domain.status == AnalysisStatus.NOT_VERIFIED


@pytest.mark.unit
def test_deceptive_userinfo_at_symbol_extracts_actual_destination_host(
    service: DomainIntelligenceService,
) -> None:
    """https://paypal.com@attacker.example/login routes to attacker.example, NOT paypal.com."""
    res = service.analyze("https://paypal.com@attacker.example/login")
    assert res.domain_analysis.ascii_hostname == "attacker.example"
    assert res.domain_analysis.has_userinfo is True
    assert res.domain_analysis.userinfo == "paypal.com"
    assert res.official_domain.status == AnalysisStatus.NOT_VERIFIED
    assert res.primary_evidence_category == EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION
    assert any(
        c.brand_id == "paypal" and c.reason_code == "DECEPTIVE_USERINFO_BRAND_SPOOF"
        for c in res.brand_analysis.possible_impersonations
    )


@pytest.mark.unit
def test_port_trailing_dot_uppercase_ip_and_malformed_inputs(
    service: DomainIntelligenceService,
) -> None:
    """Verify normalization of case, trailing dots, explicit ports, IP literals, and invalid URLs."""
    r_port = service.analyze("https://WWW.HDFC.BANK.IN.:8443/netbanking")
    assert r_port.domain_analysis.original_hostname == "WWW.HDFC.BANK.IN."
    assert r_port.domain_analysis.ascii_hostname == "www.hdfc.bank.in"
    assert r_port.domain_analysis.port == 8443
    assert r_port.domain_analysis.has_explicit_port is True
    assert r_port.official_domain.status == AnalysisStatus.VERIFIED
    assert r_port.official_domain.brand_id == "hdfc_bank"

    r_ip = service.analyze("http://192.0.2.10:8080/login")
    assert r_ip.domain_analysis.is_ip is True
    assert r_ip.analysis_status == AnalysisStatus.NOT_APPLICABLE
    assert r_ip.official_domain.status == AnalysisStatus.NOT_APPLICABLE
    assert r_ip.hosting_analysis.hosting_classification == HostingClassification.NOT_APPLICABLE

    for bad_input in ("", "   ", None, "https://bad..example/", "mailto:test@example.com"):
        r_bad = service.analyze(bad_input)
        assert r_bad.analysis_status == AnalysisStatus.INVALID_INPUT
        assert r_bad.official_domain.status == AnalysisStatus.INVALID_INPUT


# ---------------------------------------------------------------------------
# 15.3 False-Positive Tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_brand_mention_in_path_and_query_never_triggers_impersonation(
    service: DomainIntelligenceService,
) -> None:
    """Brand tokens outside the hostname must produce brand_mention_only, never impersonation."""
    r_path = service.analyze("https://example.com/articles/paypal-security-guide")
    assert r_path.official_domain.status == AnalysisStatus.NOT_VERIFIED
    assert r_path.brand_analysis.possible_impersonations == []
    assert r_path.brand_analysis.possible_lookalikes == []
    assert r_path.primary_evidence_category == EvidenceCategory.BRAND_MENTION_ONLY
    assert any(
        m.brand_id == "paypal"
        and m.location == "path"
        and m.reason_code == "BRAND_MENTION_IN_PATH"
        and m.triggers_impersonation is False
        for m in r_path.brand_analysis.brand_mentions
    )

    r_query = service.analyze("https://example.com/search?brand=microsoft")
    assert r_query.brand_analysis.possible_impersonations == []
    assert r_query.brand_analysis.possible_lookalikes == []
    assert r_query.primary_evidence_category == EvidenceCategory.BRAND_MENTION_ONLY
    assert any(
        m.brand_id == "microsoft"
        and m.location == "query"
        and m.reason_code == "BRAND_MENTION_IN_QUERY"
        and m.triggers_impersonation is False
        for m in r_query.brand_analysis.brand_mentions
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    "benign_url",
    [
        "https://pineapple.example/",
        "https://purchase.example/",
        "https://steamboat.example/river",
        "https://viva.example/?x=1&vi=2",
        "https://visited.example/x/vi/notes",
        "https://exit.example/page",
        "https://video.example/watch",
        "https://greenapples.example/orchard",
        "https://apple-orchard.example/fresh-apple-pie",
        "https://visa-travel-blog.example/tips",
        "https://ample.example/",
        "https://apply.example/",
        "https://phase.example/",
        "https://stream.example/",
        "https://user.example/",
        "https://beta.example/",
        "https://python.org/downloads/",
        "https://münchen.de/",
        "https://пример.рф/",
        "https://उदाहरण.भारत/",
        "https://例え.jp/",
    ],
)
def test_false_positive_resistance_on_unrelated_short_generic_and_idn_domains(
    service: DomainIntelligenceService,
    benign_url: str,
) -> None:
    """Ensure unrelated words, short aliases, generic terms, and legitimate IDNs have zero FPs."""
    res = service.analyze(benign_url)
    assert res.brand_analysis.possible_impersonations == [], f"Unexpected impersonation on {benign_url}"
    assert res.brand_analysis.possible_lookalikes == [], f"Unexpected lookalike on {benign_url}"
    assert res.idn_analysis.is_confusable_with_verified_brand is False, f"Unexpected IDN confusable on {benign_url}"
    assert res.idn_analysis.has_mixed_scripts is False, f"Unexpected mixed-script flag on {benign_url}"


# ---------------------------------------------------------------------------
# 15.4 Lookalike, Typosquatting & IDN / Homoglyph Tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize(
    ("url", "expected_brand", "expected_category", "expected_reason"),
    [
        ("https://paypl.example/", "paypal", EvidenceCategory.POSSIBLE_BRAND_LOOKALIKE, "LOOKALIKE_MISSING_CHAR"),
        ("https://payppal.example/", "paypal", EvidenceCategory.POSSIBLE_BRAND_LOOKALIKE, "LOOKALIKE_REPEATED_CHAR"),
        ("https://paypa1.example/login", "paypal", EvidenceCategory.POSSIBLE_BRAND_LOOKALIKE, "LOOKALIKE_CHAR_SUBSTITUTION"),
        ("https://micros0ft.example/auth", "microsoft", EvidenceCategory.POSSIBLE_BRAND_LOOKALIKE, "LOOKALIKE_CHAR_SUBSTITUTION"),
        ("https://payapl.example/", "paypal", EvidenceCategory.POSSIBLE_BRAND_LOOKALIKE, "LOOKALIKE_TRANSPOSITION"),
        ("https://pay-pal.example/login", "paypal", EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION, "HYPHENATED_BRAND_IMITATION"),
        ("https://paypal-secure-login.example/", "paypal", EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION, "BRAND_WITH_SECURITY_KEYWORDS"),
        ("https://apple-account-verify.example/", "apple", EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION, "BRAND_WITH_SECURITY_KEYWORDS"),
        ("https://sbi-kyc-update.example/", "sbi", EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION, "BRAND_WITH_SECURITY_KEYWORDS"),
        ("https://paypal.attacker.example/signin", "paypal", EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION, "BRAND_IN_DECEPTIVE_SUBDOMAIN"),
        ("https://p\u0430ypal.com/login", "paypal", EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION, "IDN_HOMOGLYPH_CONFUSABLE"),
        ("https://xn--pypal-4ve.com/login", "paypal", EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION, "IDN_HOMOGLYPH_CONFUSABLE"),
    ],
)
def test_lookalike_impersonation_and_homoglyph_detection(
    service: DomainIntelligenceService,
    url: str,
    expected_brand: str,
    expected_category: EvidenceCategory,
    expected_reason: str,
) -> None:
    res = service.analyze(url)
    assert res.official_domain.status == AnalysisStatus.NOT_VERIFIED
    assert res.primary_evidence_category == expected_category
    candidates = (
        res.brand_analysis.possible_impersonations
        if expected_category == EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION
        else res.brand_analysis.possible_lookalikes
    )
    assert any(
        c.brand_id == expected_brand and c.reason_code == expected_reason for c in candidates
    ), f"Expected ({expected_brand}, {expected_reason}) in {candidates}"


@pytest.mark.unit
def test_idn_mixed_script_whole_script_skeleton_display_and_malformed_idna(
    service: DomainIntelligenceService,
) -> None:
    """Verify UTS #39 confusables, display preservation, whole-script Cyrillic, and malformed IDNA."""
    # Mixed-script Latin + Cyrillic 'a' (U+0430)
    r_mixed = service.analyze("https://p\u0430ypal.com/login")
    assert r_mixed.idn_analysis.is_punycode is True
    assert r_mixed.idn_analysis.ascii_hostname == "xn--pypal-4ve.com"
    assert r_mixed.idn_analysis.unicode_hostname == "p\u0430ypal.com"
    # Skeleton must NEVER replace unicode_hostname!
    assert r_mixed.idn_analysis.unicode_hostname != "paypal.com"
    assert r_mixed.idn_analysis.has_mixed_scripts is True
    assert r_mixed.idn_analysis.is_confusable_with_verified_brand is True
    assert r_mixed.idn_analysis.unicode_version == "16.0.0"

    # Whole-script Cyrillic confusable of apple.com (а=0430, р=0440, р=0440, ӏ=04CF, е=0435)
    r_whole = service.analyze("https://\u0430\u0440\u0440\u04cf\u0435.example/")
    assert r_whole.idn_analysis.is_punycode is True
    assert r_whole.idn_analysis.has_mixed_scripts is False
    assert r_whole.idn_analysis.is_confusable_with_verified_brand is True
    assert any(
        c.brand_id == "apple" and c.reason_code == "UTS39_WHOLE_SCRIPT_CONFUSABLE"
        for c in r_whole.idn_analysis.possible_confusables
    )

    # Malformed Punycode / IDNA input
    r_bad_idna = service.analyze("https://xn--invalid---punycode.example/")
    assert r_bad_idna.analysis_status == AnalysisStatus.INVALID_INPUT
    assert r_bad_idna.idn_analysis.status == AnalysisStatus.INVALID_INPUT
    assert r_bad_idna.idn_analysis.idna_error is not None


# ---------------------------------------------------------------------------
# 15.5 Shared-Hosting & Multi-Tenant Tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize(
    ("url", "expected_provider", "expected_tenant_domain", "expected_tenant_id"),
    [
        ("https://alice.github.io/portfolio", "github_pages", "alice.github.io", "alice"),
        ("https://example.pages.dev/", "cloudflare_pages", "example.pages.dev", "example"),
        ("https://project.vercel.app/", "vercel", "project.vercel.app", "project"),
        ("https://customer.myshopify.com/", "shopify", "customer.myshopify.com", "customer"),
        ("https://blog.example.blogspot.com/", "blogger", "example.blogspot.com", "example"),
        ("https://sample.web.app/", "firebase_hosting", "sample.web.app", "sample"),
        ("https://example.onrender.com/", "render", "example.onrender.com", "example"),
        ("https://bucket.s3.amazonaws.com/file.html", "aws_hosting", "bucket.s3.amazonaws.com", "bucket"),
        ("https://bucket.s3.us-east-1.amazonaws.com/file.html", "aws_hosting", "bucket.s3.us-east-1.amazonaws.com", "bucket"),
        ("https://d111111abcdef8.cloudfront.net/index.html", "aws_cloudfront", "d111111abcdef8.cloudfront.net", "d111111abcdef8"),
        ("https://myapp.azurewebsites.net/", "azure_app_service", "myapp.azurewebsites.net", "myapp"),
        ("https://myblog.wordpress.com/", "wordpress_com", "myblog.wordpress.com", "myblog"),
    ],
)
def test_shared_hosting_user_controlled_tenants(
    service: DomainIntelligenceService,
    url: str,
    expected_provider: str,
    expected_tenant_domain: str,
    expected_tenant_id: str,
) -> None:
    res = service.analyze(url)
    assert res.hosting_analysis.is_shared_hosting is True
    assert res.hosting_analysis.hosting_classification == HostingClassification.USER_CONTROLLED_TENANT
    assert res.hosting_analysis.provider_id == expected_provider
    assert res.hosting_analysis.tenant_domain == expected_tenant_domain
    assert res.hosting_analysis.tenant_identifier == expected_tenant_id
    assert res.hosting_analysis.user_controlled_content is True
    assert res.hosting_analysis.content_trust == ContentTrust.UNTRUSTED_USER_CONTROLLED
    # Shared-hosting tenant must NEVER be classified as an official verified brand website
    assert res.official_domain.status == AnalysisStatus.NOT_VERIFIED


@pytest.mark.unit
def test_shared_hosting_provider_roots_vs_custom_domains_and_brand_impersonation_on_tenants(
    service: DomainIntelligenceService,
) -> None:
    """Distinguish official provider roots, custom domains, and brand spoofs on shared hosts."""
    r_gh = service.analyze("https://github.com/")
    assert r_gh.official_domain.status == AnalysisStatus.VERIFIED
    assert r_gh.hosting_analysis.is_shared_hosting is False
    assert r_gh.hosting_analysis.hosting_classification == HostingClassification.OFFICIAL_PROVIDER_ROOT

    r_wp_root = service.analyze("https://www.wordpress.com/")
    assert r_wp_root.hosting_analysis.is_shared_hosting is False
    assert r_wp_root.hosting_analysis.hosting_classification == HostingClassification.OFFICIAL_PROVIDER_ROOT

    r_custom = service.analyze("https://unrelated-custom-shop.example/")
    assert r_custom.hosting_analysis.is_shared_hosting is False
    assert r_custom.hosting_analysis.hosting_classification == HostingClassification.UNKNOWN_OR_CUSTOM_DOMAIN
    assert r_custom.hosting_analysis.content_trust == ContentTrust.UNKNOWN

    # Brand impersonation hosted on a shared-hosting tenant must flag BOTH hosting context AND impersonation
    r_spoof_tenant = service.analyze("https://hdfc-login.pages.dev/verify")
    assert r_spoof_tenant.official_domain.status == AnalysisStatus.NOT_VERIFIED
    assert r_spoof_tenant.hosting_analysis.is_shared_hosting is True
    assert r_spoof_tenant.hosting_analysis.provider_id == "cloudflare_pages"
    assert r_spoof_tenant.primary_evidence_category == EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION
    assert any(c.brand_id == "hdfc_bank" for c in r_spoof_tenant.brand_analysis.possible_impersonations)


# ---------------------------------------------------------------------------
# Strict Offline Guarantee, Determinism & Synchronous Performance Tests
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.unit
def test_service_is_strictly_offline_and_makes_zero_network_calls(
    monkeypatch: pytest.MonkeyPatch,
    service: DomainIntelligenceService,
) -> None:
    """Block socket/DNS/HTTP calls and confirm analysis completes 100% offline."""

    def _forbidden(*args: object, **kwargs: object) -> object:
        raise AssertionError("Network or DNS activity is strictly prohibited in Block 5!")

    monkeypatch.setattr(socket, "getaddrinfo", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)
    monkeypatch.setattr(requests.Session, "request", _forbidden)

    for url in (
        "https://www.paypal.com/login",
        "https://paypal-secure-login.example/",
        "https://p\u0430ypal.com/",
        "https://alice.github.io/",
        "https://sbi.bank.in/",
    ):
        res = service.analyze(url)
        assert res.metadata.offline_only is True
        assert res.metadata.contains_final_verdict is False


@pytest.mark.unit
def test_determinism_and_synchronous_latency_budget() -> None:
    """Verify deterministic serialized output and lightweight synchronous latency."""
    sample_urls = [
        "https://www.paypal.com/login",
        "https://paypal-secure-login.example/signin",
        "https://paypa1.example/account",
        "https://p\u0430ypal.com/login",
        "https://alice.github.io/site",
        "https://pineapple.example/recipes",
        "https://onlinesbi.sbi.bank.in/",
        "https://example.com/articles/paypal-security-guide",
    ]
    # Warm-up
    first_pass = [analyze_url(u).model_dump_json() for u in sample_urls]
    second_pass = [analyze_url(u).model_dump_json() for u in sample_urls]
    assert first_pass == second_pass

    # Measure average synchronous per-URL latency across 200 evaluations
    n_iters = 25
    start = time.perf_counter()
    for _ in range(n_iters):
        for u in sample_urls:
            analyze_url(u)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    avg_ms = elapsed_ms / (n_iters * len(sample_urls))
    assert avg_ms < 5.0, f"Single-URL domain intelligence exceeded 5 ms budget: {avg_ms:.3f} ms"
