"""Unit tests for offline Public Suffix List registrable-domain extraction."""

from __future__ import annotations

import pytest

from ml.data.domain_extraction import extract_domain_info, get_psl_provenance


@pytest.mark.unit
@pytest.mark.parametrize(
    ("hostname", "expected_reg", "expected_suffix", "expected_sub_count"),
    [
        ("example.com", "example.com", "com", 0),
        ("www.example.com", "example.com", "com", 1),
        ("a.b.example.co.uk", "example.co.uk", "co.uk", 2),
        ("portal.bank.org.in", "bank.org.in", "org.in", 1),
        ("income.tax.gov.in", "tax.gov.in", "gov.in", 1),
        ("EXAMPLE.COM.", "example.com", "com", 0),
        # Private PSL suffixes remain grouped under ICANN registrable domain by policy
        ("phish-login.blogspot.com", "blogspot.com", "com", 1),
        ("demo.github.io", "github.io", "io", 1),
    ],
)
def test_registrable_domain_multipart_public_suffixes(
    hostname: str,
    expected_reg: str,
    expected_suffix: str,
    expected_sub_count: int,
) -> None:
    info = extract_domain_info(hostname)
    assert info.is_valid_host is True
    assert info.is_ip is False
    assert info.has_known_public_suffix is True
    assert info.registrable_domain == expected_reg
    assert info.suffix == expected_suffix
    assert info.subdomain_count == expected_sub_count


@pytest.mark.unit
def test_ip_address_handling() -> None:
    v4 = extract_domain_info("192.168.10.25")
    assert v4.is_ip is True
    assert v4.host_type == "ipv4"
    assert v4.registrable_domain == "192.168.10.25"
    assert v4.suffix == ""
    assert v4.is_valid_host is True

    v6 = extract_domain_info("[2001:0db8::1]")
    assert v6.is_ip is True
    assert v6.host_type == "ipv6"
    assert v6.registrable_domain == "2001:db8::1"
    assert v6.is_valid_host is True


@pytest.mark.unit
def test_idna_and_punycode_handling() -> None:
    unicode_host = extract_domain_info("münchen.de")
    assert unicode_host.is_valid_host is True
    assert unicode_host.is_punycode is True
    assert unicode_host.normalized_hostname == "xn--mnchen-3ya.de"
    assert unicode_host.registrable_domain == "xn--mnchen-3ya.de"

    puny = extract_domain_info("sub.xn--bcher-kva.example.com")
    assert puny.is_valid_host is True
    assert puny.is_punycode is True
    assert puny.registrable_domain == "example.com"


@pytest.mark.unit
@pytest.mark.parametrize(
    ("bad_host", "expected_type"),
    [
        ("", "empty"),
        ("   ", "empty"),
        (None, "empty"),
        ("bad host.com", "malformed"),
        ("exa..mple.com", "malformed"),
        ("-leadinghyphen.com", "malformed"),
        ("internalhost.notarealpublicsuffixxyz", "unknown_suffix"),
        ("localhost", "unknown_suffix"),
    ],
)
def test_malformed_and_unknown_suffix_handling(bad_host: str | None, expected_type: str) -> None:
    info = extract_domain_info(bad_host)
    assert info.host_type == expected_type
    assert info.registrable_domain == ""


@pytest.mark.unit
def test_psl_provenance_offline_policy() -> None:
    prov = get_psl_provenance()
    assert prov["library"] == "tldextract"
    assert prov["include_psl_private_domains"] is False
    assert prov["live_network_fetch_disabled"] is True
    assert prov["live_dns_queries_disabled"] is True
    assert prov["psl_snapshot_sha256"] is not None
