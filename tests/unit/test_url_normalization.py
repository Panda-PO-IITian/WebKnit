"""Unit tests for conservative offline URL normalization and structural parsing."""

from __future__ import annotations

import pytest

from ml.data.url_normalization import (
    extract_url_structure_metrics,
    normalize_url,
    parse_url_record,
)


@pytest.mark.unit
def test_preserves_original_and_normalizes_scheme_host_default_port() -> None:
    raw = "HTTPS://WWW.Example.CO.UK:443/Login/Form?b=2&a=1#Section1"
    res = normalize_url(raw)

    assert res.original_url == raw
    assert res.scheme == "https"
    assert res.has_explicit_scheme is True
    assert res.hostname == "www.example.co.uk"
    assert res.registrable_domain == "example.co.uk"
    assert res.port == 443
    assert res.has_explicit_port is True
    # Path case, query parameter order, and fragment are preserved verbatim
    assert res.normalized_url == "https://www.example.co.uk/Login/Form?b=2&a=1#Section1"
    assert res.is_valid_url is True


@pytest.mark.unit
def test_keeps_non_default_ports_and_distinguishes_paths() -> None:
    a = normalize_url("http://example.com:8080/login")
    b = normalize_url("http://example.com:8080/reset")
    c = normalize_url("http://example.com:80/login")

    assert a.normalized_url == "http://example.com:8080/login"
    assert a.url_fingerprint != b.url_fingerprint
    assert c.normalized_url == "http://example.com/login"


@pytest.mark.unit
def test_root_slash_canonical_equivalence_for_http_https() -> None:
    no_slash = normalize_url("https://example.org.in")
    with_slash = normalize_url("https://example.org.in/")

    assert no_slash.normalized_url == "https://example.org.in/"
    assert no_slash.url_fingerprint == with_slash.url_fingerprint


@pytest.mark.unit
def test_scheme_less_url_does_not_invent_https_or_http() -> None:
    res = normalize_url("www.example.com/account?id=42")
    assert res.has_explicit_scheme is False
    assert res.scheme == ""
    assert res.hostname == "www.example.com"
    assert res.registrable_domain == "example.com"
    assert res.normalized_url == "www.example.com/account?id=42"
    assert res.is_valid_url is True


@pytest.mark.unit
def test_url_structure_metrics_are_local_and_accurate() -> None:
    m_root = extract_url_structure_metrics("https://www.example.com")
    assert m_root["is_https"] is True
    assert m_root["has_nonroot_path"] is False
    assert m_root["path_depth"] == 0
    assert m_root["has_query"] is False

    m_phish = extract_url_structure_metrics(
        "http://192.168.1.50:8080/verify/bank?user=a&token=b#top"
    )
    assert m_phish["is_http"] is True
    assert m_phish["is_ip"] is True
    assert m_phish["has_explicit_port"] is True
    assert m_phish["has_nonroot_path"] is True
    assert m_phish["path_depth"] == 2
    assert m_phish["has_query"] is True
    assert m_phish["query_param_count"] == 2
    assert m_phish["has_fragment"] is True


@pytest.mark.unit
def test_malformed_and_empty_urls_do_not_crash() -> None:
    empty = normalize_url("")
    assert empty.is_valid_url is False
    assert empty.parse_error == "empty_url"

    bad_port = normalize_url("https://example.com:99999/test")
    assert bad_port.is_valid_url is False
    assert bad_port.parse_error == "port_out_of_range"

    rec = parse_url_record("mailto:user@example.com")
    assert rec["is_valid_url"] is False
    assert rec["parse_error"] == "non_hierarchical_scheme"
