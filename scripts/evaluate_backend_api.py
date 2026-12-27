"""Reproducible offline API verification and performance benchmark for WebKnit Block 6.

Exercises the complete FastAPI application through ``TestClient`` (full lifespan,
real SHA-256 verified Random Forest, real Block 5 registries, real Blocks 2–5
precomputed research artifacts) and writes measured latencies, memory usage, and
sanitized real request/response examples to
``research/metrics/backend_api_benchmark_v1.json``.
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

import psutil

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from fastapi.testclient import TestClient

from backend.app.core.config import Settings
from backend.app.main import create_app

OUTPUT_PATH = PROJECT_ROOT / "research" / "metrics" / "backend_api_benchmark_v1.json"


def main() -> None:
    proc = psutil.Process()
    rss_before_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    settings = Settings(rate_limit_enabled=False)
    app = create_app(settings=settings)

    t_startup_0 = time.perf_counter()
    with TestClient(app) as client:
        startup_wall_ms = round((time.perf_counter() - t_startup_0) * 1000.0, 2)
        rss_after_startup_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
        container = app.state.container
        startup_timings = dict(container.startup_timings_ms)

        # 1. Verify all GET endpoints & measure latencies
        get_routes = [
            "/api/v1/health",
            "/api/v1/ready",
            "/openapi.json",
            "/api/v1/models/current",
            "/api/v1/brands?page=1&page_size=5",
            "/api/v1/brands/sbi",
            "/api/v1/research/overview",
            "/api/v1/research/dataset",
            "/api/v1/research/models",
            "/api/v1/research/metrics?model=random_forest",
            "/api/v1/research/pca",
            "/api/v1/research/clustering",
            "/api/v1/research/regression",
            "/api/v1/research/explainability?split=test&page=1&page_size=5",
        ]
        get_results: list[dict] = []
        sample_responses: dict[str, dict] = {}
        for route in get_routes:
            # Warm once then time 5 runs
            resp = client.get(route)
            assert resp.status_code == 200, f"GET {route} failed: {resp.status_code} {resp.text[:300]}"
            times_ms = []
            for _ in range(5):
                t0 = time.perf_counter()
                r = client.get(route)
                times_ms.append((time.perf_counter() - t0) * 1000.0)
                assert r.status_code == 200
            get_results.append(
                {
                    "route": route,
                    "status_code": resp.status_code,
                    "response_bytes": len(resp.content),
                    "mean_ms": round(statistics.mean(times_ms), 3),
                    "p95_ms": round(sorted(times_ms)[-1], 3),
                }
            )
            if route in {"/api/v1/health", "/api/v1/ready", "/api/v1/models/current", "/api/v1/brands/sbi"}:
                sample_responses[route] = resp.json()

        # 2. Single-URL scan benchmark (diverse inert & official URLs)
        single_scan_urls = [
            "https://www.paypal.com/login",
            "https://onlinesbi.sbi.bank.in/retail",
            "https://paypal-secure-login.example/verify",
            "https://paypa1.example/signin",
            "https://p\u0430ypal.com/login",
            "https://alice.github.io/portfolio",
            "https://example.com/articles/paypal-security-guide",
            "https://example.com/search?brand=microsoft",
            "https://pineapple.example/",
            "https://paypal.com@attacker.example/login",
        ]
        # Warm once
        client.post("/api/v1/scan", json={"url": single_scan_urls[0]})

        single_latencies: list[float] = []
        single_outcomes: list[dict] = []
        for idx, url in enumerate(single_scan_urls):
            t0 = time.perf_counter()
            r = client.post("/api/v1/scan", json={"url": url})
            dt_ms = (time.perf_counter() - t0) * 1000.0
            assert r.status_code == 200, f"POST /scan failed for {url}: {r.status_code} {r.text}"
            body = r.json()
            single_latencies.append(dt_ms)
            single_outcomes.append(
                {
                    "url": url,
                    "status": body["status"],
                    "ml_predicted_class": body["model_evidence"]["predicted_class"],
                    "ml_predicted_label": body["model_evidence"]["predicted_label"],
                    "ml_raw_score": body["model_evidence"]["raw_score"],
                    "domain_category": body["domain_evidence"]["primary_evidence_category"],
                    "official_brand": (body["domain_evidence"]["official_domain"] or {}).get("brand_id"),
                    "is_shared_hosting": (body["domain_evidence"]["hosting_analysis"] or {}).get("is_shared_hosting"),
                    "http_latency_ms": round(dt_ms, 2),
                }
            )
            if idx in {0, 2}:
                sample_responses[f"POST /api/v1/scan ({url})"] = body

        # 3. Domain-only benchmark
        domain_latencies: list[float] = []
        for url in single_scan_urls:
            t0 = time.perf_counter()
            r = client.post("/api/v1/domain/analyze", json={"url": url})
            domain_latencies.append((time.perf_counter() - t0) * 1000.0)
            assert r.status_code == 200
            if url == "https://p\u0430ypal.com/login":
                sample_responses["POST /api/v1/domain/analyze (IDN homoglyph)"] = r.json()

        # 4. Batch scan benchmark (mixed valid + invalid, and max-20 batch)
        mixed_batch = [
            "https://www.paypal.com/login",
            "javascript:alert(1)",
            "https://paypal-secure-login.example/verify",
            "https://alice.github.io/portfolio",
        ]
        t0 = time.perf_counter()
        r_mixed = client.post("/api/v1/scan/batch", json={"urls": mixed_batch})
        mixed_batch_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        assert r_mixed.status_code == 200
        mixed_body = r_mixed.json()
        sample_responses["POST /api/v1/scan/batch (mixed)"] = {
            "batch_id": mixed_body["batch_id"],
            "total_submitted": mixed_body["total_submitted"],
            "succeeded_count": mixed_body["succeeded_count"],
            "partial_count": mixed_body["partial_count"],
            "failed_count": mixed_body["failed_count"],
            "aggregate_processing_ms": mixed_body["aggregate_processing_ms"],
            "history_retained": mixed_body["history_retained"],
            "item_summaries": [
                {
                    "index": it["index"],
                    "status": it["status"],
                    "error_code": it["error_code"],
                    "submitted_url": it["submitted_url"],
                }
                for it in mixed_body["items"]
            ],
        }

        max_batch_urls = (single_scan_urls * 2)[:20]
        t0 = time.perf_counter()
        r_max20 = client.post("/api/v1/scan/batch", json={"urls": max_batch_urls})
        max20_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        assert r_max20.status_code == 200
        max20_body = r_max20.json()

        rss_peak_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
        model_load_count = container.inference_service.load_count

    payload = {
        "schema_version": "1.0",
        "startup": {
            "lifespan_wall_ms": startup_wall_ms,
            **startup_timings,
            "model_load_count": model_load_count,
            "rss_before_mb": rss_before_mb,
            "rss_after_startup_mb": rss_after_startup_mb,
            "rss_after_benchmarks_mb": rss_peak_mb,
        },
        "get_endpoints": get_results,
        "single_scan_benchmark": {
            "count": len(single_scan_urls),
            "mean_ms": round(statistics.mean(single_latencies), 2),
            "median_ms": round(statistics.median(single_latencies), 2),
            "min_ms": round(min(single_latencies), 2),
            "max_ms": round(max(single_latencies), 2),
            "outcomes": single_outcomes,
        },
        "domain_only_benchmark": {
            "count": len(single_scan_urls),
            "mean_ms": round(statistics.mean(domain_latencies), 2),
            "median_ms": round(statistics.median(domain_latencies), 2),
            "max_ms": round(max(domain_latencies), 2),
        },
        "batch_scan_benchmark": {
            "mixed_4_urls_http_ms": mixed_batch_ms,
            "mixed_4_urls_succeeded": mixed_body["succeeded_count"],
            "mixed_4_urls_failed": mixed_body["failed_count"],
            "max_20_urls_http_ms": max20_ms,
            "max_20_urls_succeeded": max20_body["succeeded_count"],
            "max_20_urls_ms_per_url": round(max20_ms / 20.0, 2),
        },
        "sample_responses": sample_responses,
    }

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote benchmark results to {OUTPUT_PATH}")
    print("Startup timings (ms):", payload["startup"])
    print(
        f"Single scan ({len(single_scan_urls)} URLs): mean={payload['single_scan_benchmark']['mean_ms']} ms, "
        f"median={payload['single_scan_benchmark']['median_ms']} ms, max={payload['single_scan_benchmark']['max_ms']} ms"
    )
    print(
        f"Domain only ({len(single_scan_urls)} URLs): mean={payload['domain_only_benchmark']['mean_ms']} ms"
    )
    print(
        f"Batch 20 URLs: total={max20_ms} ms ({payload['batch_scan_benchmark']['max_20_urls_ms_per_url']} ms/URL)"
    )


if __name__ == "__main__":
    main()
