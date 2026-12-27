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


def test_security_dns_discloses_only_hostname():
    import json
    from unittest.mock import Mock
    from backend.app.services.live_security.threat_intelligence.cloudflare import CloudflareSecurityAdapter
    from backend.app.services.live_security.timeout_policy import LiveCheckLimits

    client = Mock()
    adapter = CloudflareSecurityAdapter(client, LiveCheckLimits())
    response = client.fetch_single_url.return_value
    response.status_code = 200
    for address, expected in [("1.1.1.1", "no_match"), ("0.0.0.0", "unverified_match")]:
        response.body = json.dumps({"Status": 0, "Answer": [{"type": 1, "data": address}]}).encode()
        record = adapter.lookup_url("https://example.org/private?query=secret")
        assert record.status == expected
        assert client.fetch_single_url.call_args.args == (
            "https://security.cloudflare-dns.com/dns-query?name=example.org&type=A",
        )
    response.status_code = 403
    assert adapter.lookup_url("https://example.org").status == "unavailable"
    client.fetch_single_url.reset_mock()
    assert adapter.lookup_url("https://127.0.0.1").status == "unsupported_lookup"
    client.fetch_single_url.assert_not_called()
