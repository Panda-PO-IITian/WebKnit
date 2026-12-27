"""End-to-end integration tests for the WebKnit Block 6 FastAPI backend.

Splits clearly into:
    1. Live Integration Tests — exercising the real FastAPI lifespan, real SHA-256
       verified Random Forest artifact, real Block 5 registries, and real Blocks 2–5
       precomputed research outputs.
    2. Controlled Failure-Mode Simulation Tests — using isolated temp copies and
       monkeypatching to verify honest readiness degradation, SHA-256 tamper rejection,
       partial scan isolation, and missing/invalid research artifact handling.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.core.config import PROJECT_ROOT, Settings
from backend.app.main import create_app


@pytest.fixture(scope="module")
def live_client() -> TestClient:
    """Full live FastAPI client with real Random Forest, real registries, and real research data."""
    settings = Settings(rate_limit_enabled=False)
    app = create_app(settings=settings)
    with TestClient(app) as client:
        yield client


# ===========================================================================
# 1. LIVE INTEGRATION TESTS (Real Model, Real Registries, Real Research Files)
# ===========================================================================


@pytest.mark.integration
def test_live_health_readiness_openapi_and_single_model_load(live_client: TestClient) -> None:
    """Verify /health, /ready, /openapi.json, and that the Random Forest loads strictly once."""
    r_health = live_client.get("/api/v1/health")
    assert r_health.status_code == 200
    h = r_health.json()
    assert h["application_name"] == "WebKnit"
    assert h["api_version"] == "v1"
    assert h["status"] == "healthy"
    assert "C:\\" not in r_health.text

    r_ready = live_client.get("/api/v1/ready")
    assert r_ready.status_code == 200
    ready_body = r_ready.json()
    assert ready_body["ready"] is True
    assert ready_body["status"] == "ready"
    for comp in ("ml_model", "domain_registry", "shared_hosting_registry", "research_service"):
        assert ready_body["components"][comp]["ready"] is True

    r_openapi = live_client.get("/openapi.json")
    assert r_openapi.status_code == 200
    paths = r_openapi.json()["paths"]
    for expected_path in (
        "/api/v1/health",
        "/api/v1/ready",
        "/api/v1/scan",
        "/api/v1/scan/batch",
        "/api/v1/domain/analyze",
        "/api/v1/brands",
        "/api/v1/brands/{brand_id}",
        "/api/v1/models/current",
        "/api/v1/research/overview",
        "/api/v1/research/dataset",
        "/api/v1/research/models",
        "/api/v1/research/metrics",
        "/api/v1/research/pca",
        "/api/v1/research/clustering",
        "/api/v1/research/regression",
        "/api/v1/research/explainability",
    ):
        assert expected_path in paths

    # Confirm model loaded exactly once across startup and repeated scans
    container = live_client.app.state.container
    assert container.inference_service.load_count == 1
    live_client.post("/api/v1/scan", json={"url": "https://example.com/"})
    live_client.post("/api/v1/scan", json={"url": "https://www.paypal.com/login"})
    assert container.inference_service.load_count == 1


@pytest.mark.integration
def test_live_current_model_metadata_and_provisional_limitations(live_client: TestClient) -> None:
    """Verify /api/v1/models/current exposes integrity status, threshold, and 30.35% FPR caveat."""
    r = live_client.get("/api/v1/models/current")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ready"
    assert body["model_name"] == "random_forest"
    assert body["model_version"] == "v1.0.0-block3"
    assert body["artifact_integrity_status"] == "verified"
    assert body["feature_schema_version"] == "url_features_v1"
    assert body["feature_count"] == 36
    assert body["operating_threshold"] == 0.4
    assert body["calibrated_probability"] is False
    assert body["score_semantics"] == "benchmark_relative_uncalibrated_model_score"
    assert any("30.35%" in lim for lim in body["known_limitations"])
    assert "30.35%" in body["provisional_notice"]
    assert "artifacts/models" not in r.text
    assert "C:\\" not in r.text


@pytest.mark.integration
def test_live_single_scan_preserves_ml_and_domain_independence(live_client: TestClient) -> None:
    """Verify ML prediction and Domain Intelligence remain completely independent evidence."""
    # 1. Official PayPal login URL: even if URL-only ML scores high on /login, BOTH signals remain intact!
    r_pp = live_client.post("/api/v1/scan", json={"url": "https://www.paypal.com/login"})
    assert r_pp.status_code == 200
    body = r_pp.json()
    assert body["status"] == "success"
    assert body["submitted_url"] == "https://www.paypal.com/login"
    assert body["metadata"]["offline_analysis"] is True
    assert body["metadata"]["contains_final_verdict"] is True
    assert body["final_assessment"]["verdict"] == "mixed_signals"
    assert body["explanation"]["text"]
    assert "dns" in body["checks_not_performed"]
    assert "tls" in body["checks_not_performed"]

    ml = body["model_evidence"]
    assert ml["status"] == "success"
    assert ml["model_name"] == "random_forest"
    assert ml["feature_count"] == 36
    assert ml["predicted_class"] in (0, 1)
    assert ml["predicted_label"] == ("phishing" if ml["predicted_class"] == 1 else "legitimate")
    assert ml["score_semantics"] == "benchmark_relative_uncalibrated_model_score"
    assert ml["calibrated_probability"] is False
    assert ml["operating_threshold"] == 0.4
    assert ml["artifact_integrity_verified"] is True

    dom = body["domain_evidence"]
    assert dom["status"] == "success"
    assert dom["primary_evidence_category"] == "brand_official_subdomain_match"
    assert dom["official_domain"]["brand_id"] == "paypal"
    assert dom["official_domain"]["verified_domain_does_not_imply_page_safety"] is True

    # 2. HTTP URL, scheme-less URL, query preservation, deceptive '@', IDN, shared hosting
    for url, exp_dom_cat in (
        ("http://example.com/articles/paypal-security-guide", "brand_mention_only"),
        ("www.example.com/search?brand=microsoft&ref=1", "brand_mention_only"),
        ("https://paypal.com@attacker.example/login", "possible_brand_impersonation"),
        ("https://paypal-secure-login.example/verify", "possible_brand_impersonation"),
        ("https://p\u0430ypal.com/login", "possible_brand_impersonation"),
        ("https://alice.github.io/portfolio", "no_verified_brand_match"),
        ("https://unrelated-domain.example/", "no_verified_brand_match"),
    ):
        res = live_client.post("/api/v1/scan", json={"url": url})
        assert res.status_code == 200, f"Failed on {url}: {res.text}"
        b = res.json()
        assert b["status"] == "success"
        assert b["domain_evidence"]["primary_evidence_category"] == exp_dom_cat
        if "alice.github.io" in url:
            assert b["domain_evidence"]["hosting_analysis"]["is_shared_hosting"] is True
            assert b["domain_evidence"]["hosting_analysis"]["provider_id"] == "github_pages"
        if "brand=microsoft&ref=1" in url:
            assert "brand=microsoft&ref=1" in b["normalized_url"]


@pytest.mark.integration
@pytest.mark.parametrize(
    ("url", "expected_code"),
    [
        ("", "INVALID_URL"),
        ("javascript:alert(1)", "UNSUPPORTED_SCHEME"),
        ("data:text/html,test", "UNSUPPORTED_SCHEME"),
        ("file:///etc/passwd", "UNSUPPORTED_SCHEME"),
        ("https://bad..example/", "INVALID_URL"),
        ("https://example.com/" + "x" * 2100, "URL_TOO_LONG"),
    ],
)
def test_live_single_scan_rejects_malformed_or_disallowed_urls(
    live_client: TestClient,
    url: str,
    expected_code: str,
) -> None:
    r = live_client.post("/api/v1/scan", json={"url": url})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == expected_code


@pytest.mark.integration
def test_live_batch_scan_ordering_isolation_and_bounds(live_client: TestClient) -> None:
    """Verify mixed batch ordering, isolated item failures, max-20 success, and 21 rejection."""
    mixed_urls = [
        "https://www.paypal.com/login",
        "javascript:alert(1)",
        "https://paypal-secure-login.example/",
        "",
        "https://alice.github.io/site",
    ]
    r = live_client.post("/api/v1/scan/batch", json={"urls": mixed_urls})
    assert r.status_code == 200
    body = r.json()
    assert body["total_submitted"] == 5
    assert body["succeeded_count"] == 3
    assert body["failed_count"] == 2
    assert body["history_retained"] is False
    assert [it["index"] for it in body["items"]] == [0, 1, 2, 3, 4]
    assert [it["submitted_url"] for it in body["items"]] == mixed_urls
    assert len({it["scan_id"] for it in body["items"]}) == 5
    assert body["items"][0]["status"] == "success"
    assert body["items"][1]["status"] == "invalid_input"
    assert body["items"][1]["error_code"] == "UNSUPPORTED_SCHEME"
    assert body["items"][2]["status"] == "success"
    assert body["items"][3]["status"] == "invalid_input"
    assert body["items"][3]["error_code"] == "INVALID_URL"
    assert body["items"][4]["status"] == "success"

    # Maximum allowed batch size (20) succeeds
    r20 = live_client.post(
        "/api/v1/scan/batch",
        json={"urls": [f"https://site-{i}.example/" for i in range(20)]},
    )
    assert r20.status_code == 200
    assert r20.json()["succeeded_count"] == 20

    # Oversized batch (21) rejected
    r21 = live_client.post(
        "/api/v1/scan/batch",
        json={"urls": [f"https://site-{i}.example/" for i in range(21)]},
    )
    assert r21.status_code == 400
    assert r21.json()["error"]["code"] == "RESOURCE_LIMIT_EXCEEDED"


@pytest.mark.integration
def test_live_domain_only_and_brand_endpoints(live_client: TestClient) -> None:
    """Verify /api/v1/domain/analyze, /api/v1/brands, and /api/v1/brands/{brand_id}."""
    r_idn = live_client.post("/api/v1/domain/analyze", json={"url": "https://p\u0430ypal.com/login"})
    assert r_idn.status_code == 200
    b_idn = r_idn.json()
    assert b_idn["offline_analysis"] is True
    assert b_idn["contains_final_verdict"] is False
    assert b_idn["result"]["idn_analysis"]["ascii_hostname"] == "xn--pypal-4ve.com"
    assert b_idn["result"]["idn_analysis"]["has_mixed_scripts"] is True

    # Malformed hostname returns explicit invalid_input in domain-only response
    r_bad_host = live_client.post("/api/v1/domain/analyze", json={"url": "https://bad..example/"})
    assert r_bad_host.status_code == 200
    assert r_bad_host.json()["result"]["analysis_status"] == "invalid_input"

    # Verified brands list: pagination, search, category filter, and zero pending leaks
    r_list = live_client.get("/api/v1/brands?category=indian_banking&page=1&page_size=20")
    assert r_list.status_code == 200
    lb = r_list.json()
    assert lb["total_verified_organizations"] == 58
    assert lb["filtered_count"] == 12
    assert lb["registry_version"] == "1.0.0"

    r_search = live_client.get("/api/v1/brands?search=stripe")
    assert r_search.status_code == 200
    assert r_search.json()["filtered_count"] == 0  # stripe is unverified in review queue!

    r_sbi = live_client.get("/api/v1/brands/sbi")
    assert r_sbi.status_code == 200
    sbi = r_sbi.json()
    assert sbi["brand_id"] == "sbi"
    assert sbi["verified_domain_does_not_imply_page_safety"] is True
    assert any(d["hostname"] == "sbi.bank.in" for d in sbi["official_domains"])
    assert "verification_notes" not in r_sbi.text  # private internal review notes omitted

    r_missing = live_client.get("/api/v1/brands/stripe")
    assert r_missing.status_code == 404
    assert r_missing.json()["error"]["code"] == "NOT_FOUND"


@pytest.mark.integration
def test_live_all_eight_research_endpoints(live_client: TestClient) -> None:
    """Verify all 8 read-only Researcher Dashboard endpoints serve real precomputed artifacts."""
    r_ov = live_client.get("/api/v1/research/overview")
    assert r_ov.status_code == 200
    ov = r_ov.json()
    assert ov["status"] == "available"
    assert ov["provisional_production_candidate"] == "random_forest"
    assert ov["verified_brand_count"] == 58

    r_ds = live_client.get("/api/v1/research/dataset")
    assert r_ds.status_code == 200
    assert r_ds.json()["total_dataset_tables"] == 8

    r_mod = live_client.get("/api/v1/research/models")
    assert r_mod.status_code == 200
    assert "random_forest" in r_mod.json()["models_test"]
    assert len(r_mod.json()["models_test"]) == 6

    r_met = live_client.get("/api/v1/research/metrics?model=random_forest")
    assert r_met.status_code == 200
    assert r_met.json()["selected_model_filter"] == "random_forest"

    r_met_bad = live_client.get("/api/v1/research/metrics?model=nonexistent")
    assert r_met_bad.status_code == 400
    assert r_met_bad.json()["error"]["code"] == "INVALID_REQUEST"

    r_pca = live_client.get("/api/v1/research/pca")
    assert r_pca.status_code == 200
    assert "never used in the live" in r_pca.json()["research_only_boundary_notice"]

    r_cl = live_client.get("/api/v1/research/clustering")
    assert r_cl.status_code == 200
    assert "kmeans" in r_cl.json() and "dbscan" in r_cl.json()

    r_reg = live_client.get("/api/v1/research/regression")
    assert r_reg.status_code == 200
    reg = r_reg.json()
    assert "RT-IoT2022" in reg["supplementary_study_separation_notice"]
    assert "id.orig_p" in reg["port_grouping_limitation_note"]
    assert "port-reuse heuristic" in reg["port_grouping_limitation_note"]

    r_exp = live_client.get("/api/v1/research/explainability?split=test&page=1&page_size=5")
    assert r_exp.status_code == 200
    exp = r_exp.json()
    assert exp["error_samples"]["page_size"] == 5
    assert len(exp["error_samples"]["items"]) == 5

    # Pagination upper bound enforced (page_size > 50 -> 422)
    r_exp_over = live_client.get("/api/v1/research/explainability?page_size=51")
    assert r_exp_over.status_code == 422


# ===========================================================================
# 2. CONTROLLED FAILURE-MODE SIMULATION TESTS (Isolated Temp Roots / Mocks)
# ===========================================================================


@pytest.mark.integration
def test_simulated_missing_model_degrades_readiness_and_allows_domain_only(tmp_path: Path) -> None:
    """Missing model binary must fail /ready (503) and return partial_success on /scan without fake scores."""
    settings = Settings(
        rate_limit_enabled=False,
        model_artifact_path=str(tmp_path / "missing_model.joblib"),
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        r_ready = client.get("/api/v1/ready")
        assert r_ready.status_code == 503
        assert r_ready.json()["components"]["ml_model"]["ready"] is False

        r_model = client.get("/api/v1/models/current")
        assert r_model.status_code == 503
        assert r_model.json()["artifact_integrity_status"] == "missing"

        # Domain-only endpoint MUST remain operational even when ML model is missing
        r_dom = client.post("/api/v1/domain/analyze", json={"url": "https://www.paypal.com/login"})
        assert r_dom.status_code == 200
        assert r_dom.json()["result"]["official_domain"]["brand_id"] == "paypal"

        # Scan returns explicit partial_success with ZERO fabricated ML score
        r_scan = client.post("/api/v1/scan", json={"url": "https://www.paypal.com/login"})
        assert r_scan.status_code == 200
        sb = r_scan.json()
        assert sb["status"] == "partial_success"
        assert sb["model_evidence"]["status"] == "unavailable"
        assert sb["model_evidence"]["raw_score"] is None
        assert sb["model_evidence"]["predicted_class"] is None
        assert sb["model_evidence"]["error_code"] == "MODEL_UNAVAILABLE"
        assert sb["domain_evidence"]["status"] == "success"
        assert sb["domain_evidence"]["official_domain"]["brand_id"] == "paypal"


@pytest.mark.integration
def test_simulated_tampered_model_hash_rejected_with_zero_fallback(tmp_path: Path) -> None:
    """Tampered SHA-256 must fail with MODEL_INTEGRITY_ERROR and NEVER fall back to Logistic Regression."""
    tampered_bin = tmp_path / "tampered_rf.joblib"
    tampered_bin.write_bytes(b"corrupted-not-a-valid-model")

    settings = Settings(
        rate_limit_enabled=False,
        model_artifact_path=str(tampered_bin),
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        r_ready = client.get("/api/v1/ready")
        assert r_ready.status_code == 503
        assert r_ready.json()["components"]["ml_model"]["status"] == "integrity_error"

        r_model = client.get("/api/v1/models/current")
        assert r_model.status_code == 503
        assert r_model.json()["artifact_integrity_status"] == "sha256_mismatch"

        r_scan = client.post("/api/v1/scan", json={"url": "https://example.com/"})
        assert r_scan.status_code == 200
        sb = r_scan.json()
        assert sb["status"] == "partial_success"
        assert sb["model_evidence"]["error_code"] == "MODEL_INTEGRITY_ERROR"
        assert sb["model_evidence"]["model_name"] == "random_forest"
        assert sb["model_evidence"]["raw_score"] is None


@pytest.mark.integration
def test_simulated_prediction_runtime_failure_returns_honest_component_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If model.predict fails unexpectedly, /scan isolates error without crashing or leaking tracebacks."""
    import backend.app.services.inference_service as inf_mod

    settings = Settings(rate_limit_enabled=False)
    app = create_app(settings=settings)
    with TestClient(app) as client:
        monkeypatch.setattr(
            inf_mod,
            "predict_url",
            lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("simulated predictor boom")),
        )
        r = client.post("/api/v1/scan", json={"url": "https://www.paypal.com/login"})
        assert r.status_code == 200
        b = r.json()
        assert b["status"] == "partial_success"
        assert b["model_evidence"]["status"] == "error"
        assert b["model_evidence"]["raw_score"] is None
        assert "Traceback" not in r.text
        assert b["domain_evidence"]["status"] == "success"


@pytest.mark.integration
def test_simulated_invalid_brand_registry_and_missing_invalid_research_artifacts(
    tmp_path: Path,
) -> None:
    """Corrupt brand registry and missing/invalid research JSONs must report unavailable honestly."""
    bad_brands = tmp_path / "bad_brands.json"
    bad_brands.write_text('{"invalid": true}', encoding="utf-8")

    # Empty metrics dir + corrupt pca_analysis_v1.json
    empty_metrics = tmp_path / "metrics"
    empty_metrics.mkdir()
    (empty_metrics / "pca_analysis_v1.json").write_text("{corrupt json", encoding="utf-8")

    settings = Settings(
        rate_limit_enabled=False,
        verified_brands_path=str(bad_brands),
        research_metrics_dir=str(empty_metrics),
        regression_lab_dir=str(tmp_path / "missing_reg"),
        manifests_dir=str(tmp_path / "missing_manifests"),
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        r_ready = client.get("/api/v1/ready")
        assert r_ready.status_code == 503
        comps = r_ready.json()["components"]
        assert comps["domain_registry"]["ready"] is False
        assert comps["research_service"]["ready"] is False

        # Brand & domain endpoints report 503
        assert client.get("/api/v1/brands").status_code == 503
        assert client.post("/api/v1/domain/analyze", json={"url": "https://example.com"}).status_code == 503

        # Missing & corrupt research artifacts return 503 RESEARCH_DATA_UNAVAILABLE (no fake zeros)
        for route in (
            "/api/v1/research/dataset",
            "/api/v1/research/models",
            "/api/v1/research/pca",
            "/api/v1/research/clustering",
            "/api/v1/research/regression",
        ):
            rr = client.get(route)
            assert rr.status_code == 503, f"Expected 503 for {route}, got {rr.status_code}"
            assert rr.json()["error"]["code"] == "RESEARCH_DATA_UNAVAILABLE"

    # Also verify valid partial copy works cleanly when only model_comparison is present
    partial_metrics = tmp_path / "partial_metrics"
    partial_metrics.mkdir()
    shutil.copy2(
        PROJECT_ROOT / "research" / "metrics" / "model_comparison_v1.json",
        partial_metrics / "model_comparison_v1.json",
    )
    partial_settings = Settings(
        rate_limit_enabled=False,
        research_metrics_dir=str(partial_metrics),
    )
    app2 = create_app(settings=partial_settings)
    with TestClient(app2) as c2:
        r_partial = c2.get("/api/v1/research/models")
        assert r_partial.status_code == 200
        pb = r_partial.json()
        assert pb["status"] == "partial"
        assert pb["hyperparameter_tuning"] == {}
        assert any(
            s["artifact_id"] == "hyperparameter_tuning" and s["status"] == "unavailable"
            for s in pb["sources"]
        )
        # Ensure real JSON integrity was preserved
        assert json.loads((partial_metrics / "model_comparison_v1.json").read_text(encoding="utf-8"))
