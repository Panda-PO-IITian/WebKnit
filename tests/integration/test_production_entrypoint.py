"""Exercise the deployed ASGI configuration without sending network traffic."""
from unittest.mock import patch

from fastapi.testclient import TestClient

from api.index import app
from backend.app.services.live_security.dns_service import DNSIntelligenceService
from backend.app.services.live_security.rdap_service import RDAPIntelligenceService
from backend.app.services.live_security.schemas import DNSCheckResult, RDAPCheckResult


def test_production_scan_modes():
    with (
        TestClient(app, base_url="https://webknit.vercel.app") as client,
        patch.object(DNSIntelligenceService, "check_url",
                     return_value=DNSCheckResult(status="resolved")) as dns,
        patch.object(RDAPIntelligenceService, "check_url",
                     return_value=RDAPCheckResult(status="timeout")) as rdap,
    ):
        assert client.get("/api/v1/ready").json()["ready"]
        caps = client.get("/api/v1/capabilities").json()
        assert {c["check_name"] for c in caps["live_checks"] if c["available"]} == {
            "dns", "rdap", "tls", "redirect_analysis", "live_page_inspection", "threat_intelligence",
        }
        url = "https://example.org/"
        assert client.post("/api/v1/scan", json={"url": url}).status_code == 200
        assert client.post("/api/v1/scan/batch", json={"urls": [url]}).status_code == 200
        assert caps["max_batch_size_live"] == 0
        assert client.post("/api/v1/scan/batch", json={
            "urls": [url], "live_checks": {"dns": True},
        }).status_code == 400
        dns.assert_not_called()
        rdap.assert_not_called()
        response = client.post("/api/v1/scan", json={
            "url": url, "live_checks": {"dns": True, "rdap": True},
        })
        assert response.status_code == 200
        dns.assert_called_once()
        rdap.assert_called_once()
        assert response.json()["live_security"]["rdap"]["status"] == "timeout"
