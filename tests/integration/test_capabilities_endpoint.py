"""Tests for read-only GET /api/v1/capabilities endpoint (Block 9 Section 7.5)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from backend.app.core.config import Settings
from backend.app.main import create_app


@pytest.mark.integration
def test_capabilities_default_disabled_and_zero_secret_leakage() -> None:
    """Default configuration reports offline_default=True, live checks disabled, and zero leaked secrets."""
    secret_pt = "CAP_SECRET_PT_999"
    secret_uh = "CAP_SECRET_UH_888"
    secret_wr = "CAP_SECRET_WR_777"

    settings = Settings(
        rate_limit_enabled=False,
        enable_active_checks=False,
        enable_html_inspection=False,
        threat_intel_enabled=False,
        phishtank_api_key=secret_pt,
        urlhaus_auth_key=secret_uh,
        google_webrisk_api_key=secret_wr,
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        resp = client.get("/api/v1/capabilities")
        assert resp.status_code == 200
        body = resp.json()

        assert body["application_name"] == "WebKnit"
        assert body["offline_default"] is True
        assert body["active_checks_enabled"] is False
        assert body["html_inspection_enabled"] is False
        assert body["threat_intel_enabled"] is False
        assert body["policy_version"] == "risk_policy_v2"
        assert body["max_url_length"] == 2048
        assert body["max_batch_size_offline"] == 20
        assert body["max_batch_size_live"] == 5

        checks_by_name = {c["check_name"]: c for c in body["live_checks"]}
        assert len(checks_by_name) == 6
        assert all(not c["available"] for c in body["live_checks"])
        assert checks_by_name["threat_intelligence"]["requires_third_party_consent"] is True

        provs = {p["provider_id"]: p for p in body["threat_intel_providers"]}
        assert provs["openphish"]["adapter_implemented"] is False
        assert provs["urlhaus"]["credentials_configured"] is True
        assert provs["urlhaus"]["available"] is False  # disabled in config

        # Secrets and host paths MUST NEVER appear in capabilities payload
        assert secret_pt not in resp.text
        assert secret_uh not in resp.text
        assert secret_wr not in resp.text
        assert "C:\\Users" not in resp.text
        assert "Downloads\\WebKnit" not in resp.text


@pytest.mark.integration
def test_capabilities_reflects_enabled_checks_and_missing_credentials_honestly() -> None:
    """When enabled without credentials, providers requiring keys report available=False honestly."""
    settings = Settings(
        rate_limit_enabled=False,
        enable_active_checks=True,
        enable_html_inspection=True,
        threat_intel_enabled=True,
        phishtank_enabled=True,
        urlhaus_enabled=True,
        urlhaus_auth_key="",
        google_webrisk_enabled=True,
        google_webrisk_api_key="",
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        resp = client.get("/api/v1/capabilities")
        assert resp.status_code == 200
        body = resp.json()
        assert body["active_checks_enabled"] is True
        assert body["html_inspection_enabled"] is True
        assert body["threat_intel_enabled"] is True

        checks_by_name = {c["check_name"]: c for c in body["live_checks"]}
        assert checks_by_name["dns"]["available"] is True
        assert checks_by_name["live_page_inspection"]["available"] is True
        assert checks_by_name["threat_intelligence"]["available"] is True

        provs = {p["provider_id"]: p for p in body["threat_intel_providers"]}
        assert provs["phishtank"]["available"] is True
        assert provs["urlhaus"]["available"] is False
        assert provs["urlhaus"]["credentials_configured"] is False
        assert provs["google_webrisk"]["available"] is False
