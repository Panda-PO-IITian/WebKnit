"""Unit tests for Block 6 central Pydantic Settings, URL validation, and log sanitization."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from backend.app.core.config import Settings
from backend.app.core.exceptions import ErrorCode, WebKnitAPIError
from backend.app.core.logging import sanitize_hostname_for_log
from backend.app.services.scan_service import validate_submitted_url


@pytest.mark.unit
def test_settings_defaults_and_production_guardrails() -> None:
    """Verify secure defaults and strict production/model safety validators."""
    default_cfg = Settings()
    assert default_cfg.app_name == "WebKnit"
    assert default_cfg.model_name == "random_forest"
    assert default_cfg.max_batch_size == 20
    assert default_cfg.max_url_length == 2048
    assert default_cfg.log_raw_urls is False
    assert "http://localhost:5173" in default_cfg.cors_origins

    # CSV parsing for CORS & allowed hosts
    csv_cfg = Settings(
        cors_origins="https://app.example, https://research.example",  # type: ignore[arg-type]
        allowed_hosts="app.example,localhost",  # type: ignore[arg-type]
    )
    assert csv_cfg.cors_origins == ["https://app.example", "https://research.example"]
    assert csv_cfg.allowed_hosts == ["app.example", "localhost"]

    # Production must reject debug=True
    with pytest.raises(ValidationError, match="WEBKNIT_DEBUG"):
        Settings(env="production", debug=True)

    # Production must reject wildcard CORS
    with pytest.raises(ValidationError, match="Wildcard CORS"):
        Settings(env="production", cors_origins=["*"])

    # Production must reject raw URL logging
    with pytest.raises(ValidationError, match="WEBKNIT_LOG_RAW_URLS"):
        Settings(env="production", log_raw_urls=True)

    # Reject silently swapping away from provisional random_forest
    with pytest.raises(ValidationError, match="random_forest"):
        Settings(model_name="logistic_regression")


@pytest.mark.unit
def test_validate_submitted_url_accepts_valid_and_preserves_semantics() -> None:
    """Valid HTTP, HTTPS, scheme-less, query, and '@' userinfo URLs pass without silent mutation."""
    p_https = validate_submitted_url("https://www.paypal.com/login?next=/home", max_url_length=2048)
    assert p_https.scheme == "https"
    assert p_https.hostname == "www.paypal.com"
    assert p_https.query == "next=/home"

    p_http = validate_submitted_url("http://example.com/path", max_url_length=2048)
    assert p_http.scheme == "http"

    # Scheme-less URL follows Block 2 conservative policy (does not invent http/https)
    p_bare = validate_submitted_url("www.example.com/login?a=1", max_url_length=2048)
    assert p_bare.has_explicit_scheme is False
    assert p_bare.scheme == ""
    assert p_bare.hostname == "www.example.com"

    # Deceptive '@' userinfo preserved intact for Block 5 analysis; real host is attacker.example
    p_at = validate_submitted_url("https://paypal.com@attacker.example/login", max_url_length=2048)
    assert p_at.hostname == "attacker.example"
    assert "paypal.com@" in p_at.original_url


@pytest.mark.unit
@pytest.mark.parametrize(
    ("bad_url", "expected_code"),
    [
        ("", ErrorCode.INVALID_URL),
        ("   ", ErrorCode.INVALID_URL),
        ("javascript:alert(1)", ErrorCode.UNSUPPORTED_SCHEME),
        ("data:text/html,<h1>x</h1>", ErrorCode.UNSUPPORTED_SCHEME),
        ("file:///C:/Windows/win.ini", ErrorCode.UNSUPPORTED_SCHEME),
        ("ftp://files.example.com/archive.zip", ErrorCode.UNSUPPORTED_SCHEME),
        ("mailto:user@example.com", ErrorCode.UNSUPPORTED_SCHEME),
        ("https://bad..example/", ErrorCode.INVALID_URL),
        ("https://exa mple.com/login", ErrorCode.INVALID_URL),
        ("https://example.com/" + "a" * 2100, ErrorCode.URL_TOO_LONG),
    ],
)
def test_validate_submitted_url_rejects_invalid_and_unsafe_inputs(
    bad_url: str,
    expected_code: ErrorCode,
) -> None:
    with pytest.raises(WebKnitAPIError) as exc_info:
        validate_submitted_url(bad_url, max_url_length=2048)
    assert exc_info.value.error_code == expected_code
    assert exc_info.value.status_code == 400


@pytest.mark.unit
def test_sanitize_hostname_for_log_strips_userinfo_paths_and_query_tokens() -> None:
    """Confirm privacy sanitizer strips query tokens, paths, fragments, and userinfo."""
    sensitive_url = "https://user:secretpass@portal.example.com/reset?token=ABC123SECRET&email=a@b.com#frag"
    sanitized = sanitize_hostname_for_log(sensitive_url)
    assert sanitized == "portal.example.com"
    assert "ABC123SECRET" not in sanitized
    assert "secretpass" not in sanitized
    assert "a@b.com" not in sanitized
