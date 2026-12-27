"""Reproducible Block 8 live-security latency, caching, and memory overhead benchmark.

Executes strictly locally using real SHA-256-verified Random Forest inference, real Block 5
Domain Intelligence, real ``risk_policy_v2`` synthesis, and deterministic mocked/in-memory
live-security transports (NEVER visiting live phishing URLs and NEVER requiring external
API keys or live internet access).

Saves structured results to ``research/metrics/live_security_benchmark_v1.json``.
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psutil

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.core.config import Settings
from backend.app.security.destination_policy import validate_active_destination
from backend.app.security.dns_safety import PinnedDestination
from backend.app.security.safe_http_client import SafeHTTPClient, SingleHopFetchResult
from backend.app.services.domain_service import DomainService
from backend.app.services.explanation_engine.service import ExplanationEngineService
from backend.app.services.inference_service import InferenceService
from backend.app.services.live_security import (
    BoundedTTLCache,
    DNSIntelligenceService,
    LiveCheckOptions,
    LiveSecurityOrchestrator,
    RDAPIntelligenceService,
    RedirectAnalysisService,
    SafeHTMLInspectionService,
    TLSIntelligenceService,
)
from backend.app.services.live_security.threat_intelligence import (
    PhishTankAdapter,
    ThreatIntelligenceService,
    URLhausAdapter,
    evaluate_third_party_privacy_gate,
)
from backend.app.services.scan_service import ScanService


def _summarize_ms(samples: list[float]) -> dict[str, float]:
    ordered = sorted(samples)
    p95_idx = min(len(ordered) - 1, max(0, int(len(ordered) * 0.95)))
    return {
        "runs": len(samples),
        "min_ms": round(ordered[0], 4),
        "median_ms": round(statistics.median(ordered), 4),
        "mean_ms": round(statistics.mean(ordered), 4),
        "p95_ms": round(ordered[p95_idx], 4),
        "max_ms": round(ordered[-1], 4),
    }


def _always_pub_dns(host: str, qt: float, tt: float) -> list[str]:
    _ = (host, qt, tt)
    return ["93.184.216.34"]


def _build_mock_orchestrator(settings: Settings) -> LiveSecurityOrchestrator:
    """Create a deterministic in-memory orchestrator exercising all Block 8 code paths."""
    recent_date = (datetime.now(UTC) - timedelta(days=400)).isoformat()
    future_exp = (datetime.now(UTC) + timedelta(days=75)).strftime("%b %d %H:%M:%S %Y GMT")
    past_start = (datetime.now(UTC) - timedelta(days=15)).strftime("%b %d %H:%M:%S %Y GMT")

    # Realistic ~48 KiB HTML page with login form, scripts, and iframes
    filler = ("<p>WebKnit benchmark static content paragraph.</p>\n" * 900).encode("utf-8")
    realistic_html = (
        b"<!DOCTYPE html><html><head><title>Benchmark Portal</title>"
        b'<script src="https://cdn.static-bench.example/app.js"></script></head><body>'
        b'<form action="/signin" method="post"><input type="password" name="pw"></form>'
        + filler
        + b"</body></html>"
    )
    rdap_body = json.dumps(
        {
            "ldhName": "benchmark-site.com",
            "events": [{"eventAction": "registration", "eventDate": recent_date}],
            "entities": [
                {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Bench Reg"]]]}
            ],
        }
    ).encode("utf-8")
    iana_body = json.dumps(
        {"services": [[["com", "org", "net", "example"], ["https://rdap.verisign.com/com/v1/"]]]}
    ).encode("utf-8")

    def _mock_hop(
        pinned: PinnedDestination,
        method: str,
        headers: dict[str, str],
        body_in: bytes | None,
        *rest: Any,
    ) -> SingleHopFetchResult:
        _ = (method, headers, body_in, rest)
        url = pinned.target.canonical_url
        if "data.iana.org/rdap/dns.json" in url:
            return SingleHopFetchResult(
                target=pinned.target,
                pinned=pinned,
                status_code=200,
                headers={"content-type": "application/json"},
                body=iana_body,
                wire_bytes_read=len(iana_body),
                decompressed_bytes=len(iana_body),
                latency_ms=0.2,
            )
        if "rdap.verisign.com" in url:
            return SingleHopFetchResult(
                target=pinned.target,
                pinned=pinned,
                status_code=200,
                headers={"content-type": "application/rdap+json"},
                body=rdap_body,
                wire_bytes_read=len(rdap_body),
                decompressed_bytes=len(rdap_body),
                latency_ms=0.2,
            )
        if "checkurl.phishtank.com" in url:
            pt_body = b'{"results":{"in_database":false}}'
            return SingleHopFetchResult(
                target=pinned.target,
                pinned=pinned,
                status_code=200,
                headers={"content-type": "application/json"},
                body=pt_body,
                wire_bytes_read=len(pt_body),
                decompressed_bytes=len(pt_body),
                latency_ms=0.2,
            )
        if "urlhaus-api.abuse.ch" in url:
            uh_body = b'{"query_status":"no_results"}'
            return SingleHopFetchResult(
                target=pinned.target,
                pinned=pinned,
                status_code=200,
                headers={"content-type": "application/json"},
                body=uh_body,
                wire_bytes_read=len(uh_body),
                decompressed_bytes=len(uh_body),
                latency_ms=0.2,
            )
        if "/redirect-start" in url:
            return SingleHopFetchResult(
                target=pinned.target,
                pinned=pinned,
                status_code=302,
                headers={"location": "https://redirect-mid.com/hop2"},
                body=b"",
            )
        if "/hop2" in url:
            return SingleHopFetchResult(
                target=pinned.target,
                pinned=pinned,
                status_code=302,
                headers={"location": "https://redirect-final.com/page"},
                body=b"",
            )
        return SingleHopFetchResult(
            target=pinned.target,
            pinned=pinned,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=realistic_html,
            wire_bytes_read=len(realistic_html),
            decompressed_bytes=len(realistic_html),
            latency_ms=0.3,
        )

    cache = BoundedTTLCache(max_entries=512)
    mock_http = SafeHTTPClient(address_resolver=_always_pub_dns, hop_executor=_mock_hop)

    return LiveSecurityOrchestrator(
        settings=settings,
        dns_service=DNSIntelligenceService(
            cache=cache,
            record_query_fn=lambda h, rt, to: (["93.184.216.34"], 300) if rt == "A" else ([], None),
        ),
        rdap_service=RDAPIntelligenceService(http_client=mock_http, cache=cache),
        tls_service=TLSIntelligenceService(
            cache=cache,
            address_resolver=_always_pub_dns,
            handshake_fn=lambda p, to: (
                "TLSv1.3",
                {
                    "subject": ((("commonName", p.target.hostname),),),
                    "issuer": ((("organizationName", "Benchmark CA"),),),
                    "subjectAltName": (("DNS", p.target.hostname),),
                    "notBefore": past_start,
                    "notAfter": future_exp,
                },
            ),
        ),
        redirect_service=RedirectAnalysisService(http_client=mock_http),
        html_service=SafeHTMLInspectionService(http_client=mock_http),
        threat_intel_service=ThreatIntelligenceService(
            enabled=True,
            cache=cache,
            adapters=[
                PhishTankAdapter(enabled=True, api_key="BENCH_PT", http_client=mock_http),
                URLhausAdapter(enabled=True, auth_key="BENCH_UH", http_client=mock_http),
            ],
        ),
        http_client=mock_http,
    )


def main() -> None:
    proc = psutil.Process()
    rss_start_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    settings = Settings(
        rate_limit_enabled=False,
        enable_active_checks=True,
        enable_html_inspection=True,
        threat_intel_enabled=True,
        phishtank_enabled=True,
        phishtank_api_key="BENCH_PT",
        urlhaus_enabled=True,
        urlhaus_auth_key="BENCH_UH",
    )

    inf_svc = InferenceService(settings=settings)
    inf_svc.initialize()
    dom_svc = DomainService(settings=settings)
    dom_svc.initialize()
    expl_svc = ExplanationEngineService()
    orch = _build_mock_orchestrator(settings)
    scan_svc = ScanService(
        settings=settings,
        inference_service=inf_svc,
        domain_service=dom_svc,
        explanation_engine=expl_svc,
        live_orchestrator=orch,
    )

    rss_after_init_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    # 1. SSRF Destination Policy Overhead (200 iterations)
    ssrf_times: list[float] = []
    for i in range(200):
        t0 = time.perf_counter()
        validate_active_destination(f"https://bench-{i}.example.com/login")
        ssrf_times.append((time.perf_counter() - t0) * 1000.0)

    # 2. Privacy Gate Overhead (200 iterations)
    priv_times: list[float] = []
    for i in range(200):
        t0 = time.perf_counter()
        evaluate_third_party_privacy_gate(
            f"https://bench-{i}.example.com/reset?token=abc{i}",
            third_party_url_sharing_consent=True,
        )
        priv_times.append((time.perf_counter() - t0) * 1000.0)

    # 3. Component-level Cold vs Cached latencies (mocked transport — software overhead only)
    dns_cold, dns_cached = [], []
    rdap_cold, rdap_cached = [], []
    tls_cold, tls_cached = [], []
    redir_times, html_times = [], []
    ti_cold, ti_cached = [], []

    for i in range(15):
        u = f"https://comp-{i}.com/login"
        t0 = time.perf_counter()
        orch._dns.check_url(u)
        dns_cold.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        orch._dns.check_url(u)
        dns_cached.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        orch._rdap.check_url(u)
        rdap_cold.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        orch._rdap.check_url(u)
        rdap_cached.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        orch._tls.check_url(u)
        tls_cold.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        orch._tls.check_url(u)
        tls_cached.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        orch._redirect.check_url(f"https://redir-{i}.com/redirect-start")
        redir_times.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        orch._html.inspect_url(u)
        html_times.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        orch._threat_intel.check_url(u, third_party_url_sharing_consent=True)
        ti_cold.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        orch._threat_intel.check_url(u, third_party_url_sharing_consent=True)
        ti_cached.append((time.perf_counter() - t0) * 1000.0)

    # 4. Full End-to-End Scan Benchmarks (real RF + real Domain Intel + risk_policy_v2)
    all_live_opts = LiveCheckOptions(
        dns=True,
        rdap=True,
        tls=True,
        redirect_analysis=True,
        live_page_inspection=True,
        threat_intelligence=True,
    )
    offline_single_ms: list[float] = []
    live_cold_single_ms: list[float] = []
    live_warm_single_ms: list[float] = []

    for i in range(10):
        u_off = f"https://offline-bench-{i}.com/account"
        t0 = time.perf_counter()
        scan_svc.scan_url(u_off)
        offline_single_ms.append((time.perf_counter() - t0) * 1000.0)

        u_live = f"https://live-bench-{i}.com/account"
        t0 = time.perf_counter()
        scan_svc.scan_url(u_live, live_checks=all_live_opts, third_party_url_sharing_consent=True)
        live_cold_single_ms.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        scan_svc.scan_url(u_live, live_checks=all_live_opts, third_party_url_sharing_consent=True)
        live_warm_single_ms.append((time.perf_counter() - t0) * 1000.0)

    # 5. Batch Scans (20-URL offline vs 5-URL live-enabled maximum)
    t0 = time.perf_counter()
    batch_off = scan_svc.scan_batch([f"https://batch-off-{i}.com/page" for i in range(20)])
    batch_off_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    t0 = time.perf_counter()
    batch_live = scan_svc.scan_batch(
        [f"https://batch-live-{i}.com/page" for i in range(5)],
        live_checks=all_live_opts,
        third_party_url_sharing_consent=True,
    )
    batch_live_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    rss_peak_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    report = {
        "benchmark_version": "1.0",
        "block": 8,
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "methodology_note": (
            "Measured strictly locally using real Block 3 Random Forest (v1.0.0-block3), "
            "real Block 5 Domain Intelligence, real Block 8 risk_policy_v2 synthesis, and "
            "deterministic mocked in-memory transports. Network RTT is excluded; real internet "
            "latency adds external DNS/RDAP/TLS/HTTP/provider round-trip times bounded by "
            "configured per-check timeouts (2-4s) and overall scan timeout (10s)."
        ),
        "configured_bounds": {
            "dns_query_timeout_seconds": settings.dns_query_timeout_seconds,
            "dns_total_timeout_seconds": settings.dns_total_timeout_seconds,
            "rdap_timeout_seconds": settings.rdap_timeout_seconds,
            "tls_timeout_seconds": settings.tls_timeout_seconds,
            "http_request_timeout_seconds": settings.http_request_timeout_seconds,
            "threat_intel_timeout_seconds": settings.threat_intel_timeout_seconds,
            "overall_scan_timeout_seconds": settings.scan_timeout_seconds,
            "max_redirects": settings.max_redirects,
            "html_max_wire_bytes": settings.html_max_wire_bytes,
            "html_max_decompressed_bytes": settings.html_max_decompressed_bytes,
            "offline_max_batch_size": settings.max_batch_size,
            "live_max_batch_size": settings.live_max_batch_size,
            "live_check_concurrency": settings.live_check_concurrency,
        },
        "security_boundary_overhead": {
            "destination_policy_validation": _summarize_ms(ssrf_times),
            "third_party_privacy_gate": _summarize_ms(priv_times),
        },
        "component_software_overhead_mocked_transport": {
            "dns_cold": _summarize_ms(dns_cold),
            "dns_cache_hit": _summarize_ms(dns_cached),
            "rdap_cold": _summarize_ms(rdap_cold),
            "rdap_cache_hit": _summarize_ms(rdap_cached),
            "tls_cold": _summarize_ms(tls_cold),
            "tls_cache_hit": _summarize_ms(tls_cached),
            "redirect_2_hops": _summarize_ms(redir_times),
            "static_html_48kib": _summarize_ms(html_times),
            "threat_intel_2_providers_cold": _summarize_ms(ti_cold),
            "threat_intel_2_providers_cache_hit": _summarize_ms(ti_cached),
        },
        "end_to_end_scan_latency": {
            "offline_single_scan": _summarize_ms(offline_single_ms),
            "live_all_6_checks_cold_mocked": _summarize_ms(live_cold_single_ms),
            "live_all_6_checks_warm_cache_mocked": _summarize_ms(live_warm_single_ms),
            "offline_batch_20_urls_total_ms": batch_off_ms,
            "offline_batch_20_succeeded": batch_off.succeeded_count,
            "live_batch_5_urls_total_ms": batch_live_ms,
            "live_batch_5_succeeded": batch_live.succeeded_count,
        },
        "memory_rss_mb": {
            "before_init": rss_start_mb,
            "after_model_and_services_init": rss_after_init_mb,
            "after_all_benchmarks": rss_peak_mb,
            "benchmark_delta_mb": round(rss_peak_mb - rss_after_init_mb, 2),
        },
        "model_load_count": inf_svc.load_count,
    }

    out_path = PROJECT_ROOT / "research" / "metrics" / "live_security_benchmark_v1.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote benchmark report to {out_path}")
    print(json.dumps(report["end_to_end_scan_latency"], indent=2))
    print(json.dumps(report["memory_rss_mb"], indent=2))


if __name__ == "__main__":
    main()
