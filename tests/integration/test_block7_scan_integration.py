"""End-to-end live integration, batch isolation, failure-mode, and immutability tests for Block 7."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest
import requests
from fastapi.testclient import TestClient

from backend.app.core.config import PROJECT_ROOT, Settings
from backend.app.main import create_app
from ml.data.data_validation import compute_file_sha256

EXPECTED_SPLIT_SHA256 = "b91034534acd3a022c2497bbbf265edce97b3f2439856bacbbae9a6c04e0a958"
EXPECTED_RF_SHA256 = "ae023023407ff5f40b4ee7fed8ea1591ab99878ef1f08efa90f0032fdfe34176"
EXPECTED_RF_BYTES = 27_399_204


@pytest.fixture(scope="module")
def block7_live_client() -> TestClient:
    """Live FastAPI client with real Random Forest, real registries, and Block 7 engine."""
    settings = Settings(rate_limit_enabled=False)
    app = create_app(settings=settings)
    with TestClient(app) as client:
        yield client


@pytest.mark.integration
def test_live_flagship_urls_produce_accurate_verdicts_and_explanations(
    block7_live_client: TestClient,
) -> None:
    """Exercise live /api/v1/scan across GitHub, PayPal, SBI, imitation, lookalike, path mention, and unknown."""
    cases = [
        ("https://github.com/login", "mixed_signals", "RULE_A_CONFLICTING_ML_AND_OFFICIAL_DOMAIN"),
        ("https://www.paypal.com/login", "mixed_signals", "RULE_A_CONFLICTING_ML_AND_OFFICIAL_DOMAIN"),
        ("https://onlinesbi.sbi.bank.in/retail", "no_strong_indicators", "RULE_E_LEGIT_ML_AND_OFFICIAL_DOMAIN"),
        ("https://paypal-secure-login.example/verify", "suspicious", "RULE_B_CORROBORATED_IMPERSONATION_OR_LOOKALIKE"),
        ("https://paypa1.example/signin", "suspicious", "RULE_B_CORROBORATED_IMPERSONATION_OR_LOOKALIKE"),
        ("https://p\u0430ypal.com/login", "suspicious", "RULE_B_CORROBORATED_IMPERSONATION_OR_LOOKALIKE"),
        ("https://paypal.com@attacker.example/login", "suspicious", "RULE_B_CORROBORATED_IMPERSONATION_OR_LOOKALIKE"),
        ("https://www.example.com/articles/paypal-security-guide", "no_strong_indicators", "RULE_F_LEGIT_ML_AND_NO_STRONG_DOMAIN_WARNING"),
        ("https://www.example.com/search?brand=microsoft", "no_strong_indicators", "RULE_F_LEGIT_ML_AND_NO_STRONG_DOMAIN_WARNING"),
        ("https://www.example.com/", "no_strong_indicators", "RULE_F_LEGIT_ML_AND_NO_STRONG_DOMAIN_WARNING"),
        ("https://alice.github.io/portfolio", "suspicious", "RULE_D_ML_PHISHING_WITHOUT_DOMAIN_CORROBORATION"),
    ]

    for url, expected_verdict, expected_rule in cases:
        resp = block7_live_client.post("/api/v1/scan", json={"url": url})
        assert resp.status_code == 200, f"Scan failed for {url}: {resp.text}"
        body = resp.json()

        assert body["status"] == "success"
        assert body["metadata"]["contains_final_verdict"] is True
        assert body["metadata"]["policy_version"] == "risk_policy_v2"
        assert body["metadata"]["explanation_generator_version"] == "explanation_v2"
        assert body["metadata"]["offline_analysis"] is True

        fa = body["final_assessment"]
        assert fa["verdict"] == expected_verdict, f"URL {url}: got {fa}"
        assert fa["applied_rule_id"] == expected_rule, f"URL {url}: got {fa}"

        expl = body["explanation"]
        assert expl["language"] == "en"
        assert len(expl["text"]) >= 50
        assert len(expl["evidence_references"]) >= 1

        # Public scan response must NOT leak internal Researcher trace or full raw ledger
        assert "explanation_trace" not in body
        assert "researcher_record" not in body
        assert "evidence_ledger" not in body

        # All 6 future Block 8 security slots must remain not_requested
        assert len(body["future_security_checks"]) == 6
        assert all(s["check_status"] == "not_requested" for s in body["future_security_checks"])
        assert "offline_evidence_synthesis_and_explanation" in body["checks_performed"]
        assert body["timings"]["synthesis_total_ms"] is not None

    # Confirm model was never reloaded across all 11 scans
    assert block7_live_client.app.state.container.inference_service.load_count == 1


@pytest.mark.integration
def test_live_batch_scan_independent_verdicts_and_zero_cross_leakage(
    block7_live_client: TestClient,
) -> None:
    """Every batch item must get its own isolated verdict, explanation, and recommendation."""
    urls = [
        "https://github.com/login",
        "https://paypal-secure-login.example/verify",
        "https://onlinesbi.sbi.bank.in/retail",
        "javascript:alert(1)",
        "",
    ]
    resp = block7_live_client.post("/api/v1/scan/batch", json={"urls": urls})
    assert resp.status_code == 200
    body = resp.json()

    assert body["contains_final_verdict"] is True
    assert body["policy_version"] == "risk_policy_v2"
    assert body["history_retained"] is False
    assert body["total_submitted"] == 5
    assert body["succeeded_count"] == 3
    assert body["failed_count"] == 2

    items = body["items"]
    assert [it["final_assessment"]["verdict"] for it in items] == [
        "mixed_signals",
        "suspicious",
        "no_strong_indicators",
        "invalid_input",
        "invalid_input",
    ]

    # Strict cross-item isolation: SBI explanation must not mention GitHub or PayPal
    sbi_expl = items[2]["explanation"]["text"].lower()
    assert "state bank of india" in sbi_expl
    assert "github" not in sbi_expl
    assert "paypal" not in sbi_expl

    # Invalid entries still receive clear natural-English explanations and safe recommendations
    for bad_idx in (3, 4):
        assert items[bad_idx]["result"] is None
        assert "valid or supported" in items[bad_idx]["explanation"]["text"].lower()
        assert items[bad_idx]["recommended_action"]["action_type"] == "check_address_format"


@pytest.mark.integration
def test_live_researcher_inspection_interface_traceability_and_no_persistence(
    block7_live_client: TestClient,
) -> None:
    """Read-only Researcher inspection service exposes full ledger & trace without storing URLs."""
    scan_svc = block7_live_client.app.state.container.scan_service
    rec = scan_svc.inspect_scan_for_researcher("https://www.paypal.com/login")

    assert rec.verdict == "mixed_signals"
    assert rec.applied_rule_id == "RULE_A_CONFLICTING_ML_AND_OFFICIAL_DOMAIN"
    assert rec.has_conflicting_signals is True
    assert rec.policy_version == "risk_policy_v2"
    assert len(rec.explanation_trace) >= 3
    ledger_ids = rec.evidence_ledger.by_id()
    for step in rec.explanation_trace:
        assert step.evidence_ids
        assert all(ev_id in ledger_ids for ev_id in step.evidence_ids)
    assert rec.model_metadata["model_name"] == "random_forest"
    assert rec.model_metadata["operating_threshold"] == 0.4
    assert rec.registry_metadata["registry_version"] == "1.0.0"
    assert "dns" in rec.not_requested_checks


@pytest.mark.integration
def test_simulated_component_outages_produce_honest_verdicts_and_explanations(
    tmp_path: Path,
) -> None:
    """Simulated missing model and corrupt brand registry degrade verdicts honestly."""
    # 1. Missing ML model
    app_no_ml = create_app(
        settings=Settings(
            rate_limit_enabled=False,
            model_artifact_path=str(tmp_path / "does_not_exist.joblib"),
        )
    )
    with TestClient(app_no_ml) as c_no_ml:
        r_unknown = c_no_ml.post("/api/v1/scan", json={"url": "https://www.example.com/"})
        assert r_unknown.status_code == 200
        b_u = r_unknown.json()
        assert b_u["final_assessment"]["verdict"] == "insufficient_information"
        assert b_u["final_assessment"]["applied_rule_id"] == "RULE_G2_MODEL_UNAVAILABLE_NO_STRONG_WARNING"
        assert "unavailable" in b_u["explanation"]["text"].lower()

        r_imp = c_no_ml.post("/api/v1/scan", json={"url": "https://paypal-secure-login.example/verify"})
        assert r_imp.status_code == 200
        b_i = r_imp.json()
        assert b_i["final_assessment"]["verdict"] == "suspicious"
        assert b_i["final_assessment"]["applied_rule_id"] == "RULE_G1_MODEL_UNAVAILABLE_STRONG_DOMAIN_WARNING"

    # 2. Corrupt brand registry -> domain service unavailable
    bad_brands = tmp_path / "corrupt_brands.json"
    bad_brands.write_text('{"broken": true}', encoding="utf-8")
    app_no_dom = create_app(
        settings=Settings(
            rate_limit_enabled=False,
            verified_brands_path=str(bad_brands),
        )
    )
    with TestClient(app_no_dom) as c_no_dom:
        r_legit = c_no_dom.post("/api/v1/scan", json={"url": "https://www.example.com/"})
        assert r_legit.status_code == 200
        assert r_legit.json()["final_assessment"]["verdict"] == "insufficient_information"
        assert r_legit.json()["final_assessment"]["applied_rule_id"] == "RULE_H2_DOMAIN_UNAVAILABLE_ML_LEGITIMATE"

        r_phish = c_no_dom.post("/api/v1/scan", json={"url": "https://paypal-secure-login.example/verify"})
        assert r_phish.status_code == 200
        assert r_phish.json()["final_assessment"]["verdict"] == "suspicious"
        assert r_phish.json()["final_assessment"]["applied_rule_id"] == "RULE_H1_DOMAIN_UNAVAILABLE_ML_PHISHING"


@pytest.mark.security
def test_block7_strict_offline_guarantee_and_previous_artifacts_immutable(
    block7_live_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Confirm zero outbound network calls during Block 7 synthesis and intact Blocks 2–5 artifacts."""
    def _forbidden(*args: object, **kwargs: object) -> object:
        raise AssertionError("Outbound network activity is strictly forbidden in Block 7!")

    monkeypatch.setattr(socket, "getaddrinfo", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)
    monkeypatch.setattr(requests.Session, "request", _forbidden)

    r = block7_live_client.post("/api/v1/scan", json={"url": "https://github.com/login"})
    assert r.status_code == 200
    assert r.json()["final_assessment"]["verdict"] == "mixed_signals"

    rf_path = PROJECT_ROOT / "artifacts" / "models" / "random_forest" / "model.joblib"
    assert rf_path.stat().st_size == EXPECTED_RF_BYTES
    assert compute_file_sha256(rf_path) == EXPECTED_RF_SHA256
    splits = PROJECT_ROOT / "data" / "manifests" / "splits"
    summary = json.loads((splits / "split_summary_v1.json").read_text(encoding="utf-8"))
    assert summary["split_manifest_sha256"] == EXPECTED_SPLIT_SHA256
    private_split = splits / "split_manifest_v1.parquet"
    if private_split.exists():
        assert compute_file_sha256(private_split) == EXPECTED_SPLIT_SHA256
