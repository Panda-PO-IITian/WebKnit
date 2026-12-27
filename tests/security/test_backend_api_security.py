"""Security, privacy, offline-guarantee, and immutability tests for Block 6 FastAPI backend."""

from __future__ import annotations

import logging
import json
import socket

import pytest
import requests
from fastapi.testclient import TestClient

from backend.app.core.config import PROJECT_ROOT, Settings
from backend.app.main import create_app
from ml.data.data_validation import compute_file_sha256

EXPECTED_SPLIT_SHA256 = "b91034534acd3a022c2497bbbf265edce97b3f2439856bacbbae9a6c04e0a958"
EXPECTED_RF_SHA256 = "ae023023407ff5f40b4ee7fed8ea1591ab99878ef1f08efa90f0032fdfe34176"


@pytest.mark.security
def test_cors_allowed_vs_disallowed_origins_and_security_headers() -> None:
    """Verify explicit CORS allowlist enforcement and hardening response headers."""
    settings = Settings(
        rate_limit_enabled=False,
        cors_origins=["http://localhost:5173"],
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        r_ok = client.options(
            "/api/v1/scan",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert r_ok.status_code == 200
        assert r_ok.headers.get("access-control-allow-origin") == "http://localhost:5173"

        r_bad = client.options(
            "/api/v1/scan",
            headers={
                "Origin": "https://untrusted-origin.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert "access-control-allow-origin" not in r_bad.headers

        r_scan = client.post("/api/v1/scan", json={"url": "https://example.com/"})
        assert r_scan.status_code == 200
        assert r_scan.headers.get("x-content-type-options") == "nosniff"
        assert r_scan.headers.get("x-frame-options") == "DENY"
        assert r_scan.headers.get("cache-control") == "no-store"
        assert r_scan.headers.get("x-request-id")


@pytest.mark.security
def test_oversized_request_body_and_invalid_schema_rejection() -> None:
    """Verify HTTP 413 on oversized bodies and HTTP 422 on malformed/extra-field payloads."""
    settings = Settings(rate_limit_enabled=False, max_request_body_bytes=1024)
    app = create_app(settings=settings)
    with TestClient(app) as client:
        huge_payload = {"url": "https://example.com/" + ("a" * 2000)}
        r_413 = client.post("/api/v1/scan", json=huge_payload)
        assert r_413.status_code == 413
        assert r_413.json()["error"]["code"] == "RESOURCE_LIMIT_EXCEEDED"

        # Extra unexpected field rejected (ConfigDict extra='forbid')
        r_422 = client.post(
            "/api/v1/scan",
            json={"url": "https://example.com/", "unexpected_field": True},
        )
        assert r_422.status_code == 422
        assert r_422.json()["error"]["code"] == "INVALID_REQUEST"
        assert "Traceback" not in r_422.text


@pytest.mark.security
def test_process_local_rate_limiter_enforces_429_while_exempting_health() -> None:
    """Verify configurable process-local rate limit returns 429 + Retry-After."""
    settings = Settings(
        rate_limit_enabled=True,
        rate_limit_requests=3,
        rate_limit_window_seconds=60,
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        for _ in range(3):
            assert client.get("/api/v1/brands?page=1&page_size=2").status_code == 200
        r_limited = client.get("/api/v1/brands?page=1&page_size=2")
        assert r_limited.status_code == 429
        assert r_limited.json()["error"]["code"] == "RESOURCE_LIMIT_EXCEEDED"
        assert int(r_limited.headers["retry-after"]) >= 1

        # Health endpoint remains exempt so liveness checks do not break
        assert client.get("/api/v1/health").status_code == 200


@pytest.mark.security
def test_strict_offline_guarantee_blocks_all_outbound_network_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Monkeypatch socket/DNS/HTTP clients to prove scan endpoints make zero outbound calls."""
    settings = Settings(rate_limit_enabled=False)
    app = create_app(settings=settings)
    with TestClient(app) as client:

        def _forbidden(*args: object, **kwargs: object) -> object:
            raise AssertionError("Outbound network / DNS activity is strictly prohibited in Block 6!")

        monkeypatch.setattr(socket, "getaddrinfo", _forbidden)
        monkeypatch.setattr(socket, "create_connection", _forbidden)
        monkeypatch.setattr(requests.Session, "request", _forbidden)

        assert client.post("/api/v1/scan", json={"url": "https://www.paypal.com/login"}).status_code == 200
        assert (
            client.post(
                "/api/v1/scan/batch",
                json={"urls": ["https://paypal-secure-login.example/", "https://alice.github.io/"]},
            ).status_code
            == 200
        )
        assert (
            client.post("/api/v1/domain/analyze", json={"url": "https://p\u0430ypal.com/login"}).status_code
            == 200
        )


@pytest.mark.security
def test_privacy_raw_urls_and_secrets_never_logged_or_exposed(
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Confirm submitted query tokens/PII never appear in logs and secrets/paths never leak."""
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "VT_TOP_SECRET_DUMMY_987654")
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "GSB_TOP_SECRET_DUMMY_123456")

    settings = Settings(rate_limit_enabled=False)
    app = create_app(settings=settings)
    webknit_logger = logging.getLogger("webknit")
    orig_propagate = webknit_logger.propagate
    webknit_logger.propagate = True
    try:
        with caplog.at_level(logging.INFO, logger="webknit"), TestClient(app) as client:
            secret_url = "https://portal.example.com/reset?token=SECRET_RESET_TOKEN_999&email=alice@example.com"
            r_scan = client.post("/api/v1/scan", json={"url": secret_url})
            assert r_scan.status_code == 200

            for route in (
                "/api/v1/health",
                "/api/v1/ready",
                "/api/v1/models/current",
                "/api/v1/research/overview",
            ):
                resp = client.get(route)
                assert "VT_TOP_SECRET_DUMMY_987654" not in resp.text
                assert "GSB_TOP_SECRET_DUMMY_123456" not in resp.text
                assert "C:\\Users" not in resp.text
                assert "Downloads\\WebKnit" not in resp.text

            all_logs = "\n".join(rec.getMessage() for rec in caplog.records)
            assert "SECRET_RESET_TOKEN_999" not in all_logs
            assert "alice@example.com" not in all_logs
            assert "VT_TOP_SECRET_DUMMY_987654" not in all_logs
            assert "portal.example.com" in all_logs
    finally:
        webknit_logger.propagate = orig_propagate


@pytest.mark.security
def test_no_public_model_upload_or_registry_mutation_routes_and_artifact_immutability() -> None:
    """Confirm API is read-only for models/brands/research and Blocks 1–5 artifacts are untouched."""
    settings = Settings(rate_limit_enabled=False)
    app = create_app(settings=settings)
    with TestClient(app) as client:
        assert client.post("/api/v1/models/upload", json={}).status_code in {404, 405}
        assert client.post("/api/v1/models/retrain", json={}).status_code in {404, 405}
        assert client.put("/api/v1/brands/paypal", json={}).status_code in {404, 405}
        assert client.delete("/api/v1/brands/paypal").status_code in {404, 405}

    splits = PROJECT_ROOT / "data" / "manifests" / "splits"
    summary = json.loads((splits / "split_summary_v1.json").read_text(encoding="utf-8"))
    assert summary["split_manifest_sha256"] == EXPECTED_SPLIT_SHA256
    private_split = splits / "split_manifest_v1.parquet"
    if private_split.exists():
        assert compute_file_sha256(private_split) == EXPECTED_SPLIT_SHA256
    assert (
        compute_file_sha256(PROJECT_ROOT / "artifacts" / "models" / "random_forest" / "model.joblib")
        == EXPECTED_RF_SHA256
    )
