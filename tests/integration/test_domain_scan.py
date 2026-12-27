"""Exercise the domain-only mode with simulated providers."""

from types import SimpleNamespace
from unittest.mock import Mock

from backend.app.api.v1.endpoints.capabilities import get_capabilities
from backend.app.core.config import Settings
from backend.app.services.live_security.orchestrator import LiveSecurityOrchestrator
from backend.app.services.live_security.schemas import (
    DNSCheckResult,
    LiveCheckOptions,
    RDAPCheckResult,
)


def test_domain_only_mode():
    settings = Settings(_env_file=None, enable_domain_lookups=True, enable_active_checks=False)
    caps = get_capabilities(
        SimpleNamespace(
            settings=settings,
            explanation_engine=SimpleNamespace(policy_version="v2", explanation_version="v1"),
        )
    )
    assert {c.check_name for c in caps.live_checks if c.available} == {"dns", "rdap"}
    dns, rdap, blocked = Mock(), Mock(), Mock()
    dns.check_url.return_value = DNSCheckResult(status="resolved")
    rdap.check_url.return_value = RDAPCheckResult(status="timeout")
    service = LiveSecurityOrchestrator(
        settings=settings,
        dns_service=dns,
        rdap_service=rdap,
        tls_service=blocked,
        redirect_service=blocked,
        html_service=blocked,
    )
    url = "https://example.org/"
    offline, _ = service.run_requested_checks(url, options=LiveCheckOptions())
    assert not offline.executed_checks
    assert not dns.mock_calls and not rdap.mock_calls
    result, _ = service.run_requested_checks(
        url,
        options=LiveCheckOptions(
            dns=True, rdap=True, tls=True, redirect_analysis=True, live_page_inspection=True
        ),
    )
    assert set(result.executed_checks) == {"dns", "rdap"}
    assert result.dns.status == "resolved" and result.rdap.status == "timeout"
    assert not blocked.mock_calls
    assert not result.third_party_url_sharing_consent
