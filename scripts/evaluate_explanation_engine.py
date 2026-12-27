"""Reproducible Block 7 performance benchmark and scenario-matrix evaluator.

Measures real local timings and memory overhead for:
    * Evidence normalization
    * Decision policy evaluation (risk_policy_v1)
    * Natural-English explanation generation (explanation_v1)
    * Complete Block 7 single-URL scan vs. Block 6 baseline
    * Bounded batch scans (mixed 5-URL and maximum 20-URL)
    * Memory RSS overhead

Saves structured benchmark results and sanitized real scan/trace samples to
``research/metrics/explanation_engine_benchmark_v1.json``.
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import psutil
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.core.config import Settings
from backend.app.main import create_app
from backend.app.services.explanation_engine import ExplanationEngineService

OUTPUT_PATH = PROJECT_ROOT / "research" / "metrics" / "explanation_engine_benchmark_v1.json"
BLOCK6_BENCH_PATH = PROJECT_ROOT / "research" / "metrics" / "backend_api_benchmark_v1.json"

FLAGSHIP_URLS: list[str] = [
    "https://github.com/login",
    "https://www.paypal.com/login",
    "https://onlinesbi.sbi.bank.in/retail",
    "https://paypal-secure-login.example/verify",
    "https://paypa1.example/signin",
    "https://p\u0430ypal.com/login",
    "https://paypal.com@attacker.example/login",
    "https://www.example.com/articles/paypal-security-guide",
    "https://example.com/articles/paypal-security-guide",
    "https://www.example.com/search?brand=microsoft",
    "https://alice.github.io/portfolio",
    "https://www.example.com/",
    "http://192.168.1.10/login",
]

BLOCK6_SAME_10_URLS: list[str] = [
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


def _rss_mb() -> float:
    return round(psutil.Process().memory_info().rss / (1024 * 1024), 2)


def main() -> None:
    rss_start = _rss_mb()

    # Measure isolated ExplanationEngineService instantiation memory
    t_eng0 = time.perf_counter()
    _standalone_engine = ExplanationEngineService()
    engine_init_ms = round((time.perf_counter() - t_eng0) * 1000.0, 4)
    rss_after_engine = _rss_mb()

    settings = Settings(rate_limit_enabled=False)
    app = create_app(settings=settings)

    with TestClient(app) as client:
        rss_after_startup = _rss_mb()
        container = client.app.state.container
        scan_svc = container.scan_service

        # Warm-up 1 call so scikit-learn thread pool is warm
        client.post("/api/v1/scan", json={"url": "https://www.example.com/"})

        # 1. Measure identical 10-URL set used in Block 6 benchmark for apples-to-apples comparison
        ten_http_ms: list[float] = []
        ten_norm_ms: list[float] = []
        ten_policy_ms: list[float] = []
        ten_expl_ms: list[float] = []
        ten_synth_ms: list[float] = []

        for url in BLOCK6_SAME_10_URLS:
            t0 = time.perf_counter()
            r = client.post("/api/v1/scan", json={"url": url})
            assert r.status_code == 200
            ten_http_ms.append(round((time.perf_counter() - t0) * 1000.0, 3))
            timings = r.json()["timings"]
            ten_norm_ms.append(float(timings["evidence_normalization_ms"]))
            ten_policy_ms.append(float(timings["decision_policy_ms"]))
            ten_expl_ms.append(float(timings["explanation_generation_ms"]))
            ten_synth_ms.append(float(timings["synthesis_total_ms"]))

        # 2. Micro-benchmark pure synthesis across 200 iterations on real captured ML + Domain objects
        sample_url = "https://github.com/login"
        sample_ml = container.inference_service.predict_single(sample_url)
        sample_dom = container.domain_service.analyze_for_scan(sample_url)
        micro_norm: list[float] = []
        micro_policy: list[float] = []
        micro_expl: list[float] = []
        micro_total: list[float] = []
        for idx in range(200):
            syn = container.explanation_engine.evaluate(
                scan_id=f"micro-{idx}",
                submitted_url=sample_url,
                normalized_url=sample_url,
                checked_at_utc="2026-11-20T10:00:00+00:00",
                model_evidence=sample_ml,
                domain_evidence=sample_dom,
            )
            micro_norm.append(syn.timings.evidence_normalization_ms)
            micro_policy.append(syn.timings.decision_policy_ms)
            micro_expl.append(syn.timings.explanation_generation_ms)
            micro_total.append(syn.timings.total_synthesis_ms)

        # 3. Capture real flagship scan outputs & Researcher traces
        flagship_records: list[dict[str, object]] = []
        for url in FLAGSHIP_URLS:
            r = client.post("/api/v1/scan", json={"url": url})
            assert r.status_code == 200
            body = r.json()
            trace_rec = scan_svc.inspect_scan_for_researcher(url)
            flagship_records.append(
                {
                    "url": url,
                    "ml_predicted_class": body["model_evidence"]["predicted_class"],
                    "ml_predicted_label": body["model_evidence"]["predicted_label"],
                    "ml_raw_score": body["model_evidence"]["raw_score"],
                    "domain_category": body["domain_evidence"]["primary_evidence_category"],
                    "official_brand_id": (
                        body["domain_evidence"]["official_domain"]["brand_id"]
                        if body["domain_evidence"].get("official_domain")
                        else None
                    ),
                    "verdict": body["final_assessment"]["verdict"],
                    "verdict_label": body["final_assessment"]["verdict_label"],
                    "applied_rule_id": body["final_assessment"]["applied_rule_id"],
                    "has_conflicting_signals": body["final_assessment"]["has_conflicting_signals"],
                    "explanation_text": body["explanation"]["text"],
                    "evidence_references": body["explanation"]["evidence_references"],
                    "recommended_action_type": body["recommended_action"]["action_type"],
                    "recommended_action_text": body["recommended_action"]["text"],
                    "timings": body["timings"],
                    "trace_sentence_count": len(trace_rec.explanation_trace),
                    "explanation_trace": [t.model_dump(mode="json") for t in trace_rec.explanation_trace],
                }
            )

        # 4. Batch benchmarks (mixed 5 URLs + max 20 URLs)
        mixed_urls = [
            "https://github.com/login",
            "javascript:alert(1)",
            "https://paypal-secure-login.example/verify",
            "https://onlinesbi.sbi.bank.in/retail",
            "https://alice.github.io/portfolio",
        ]
        t_bm = time.perf_counter()
        r_mixed = client.post("/api/v1/scan/batch", json={"urls": mixed_urls})
        assert r_mixed.status_code == 200
        mixed_http_ms = round((time.perf_counter() - t_bm) * 1000.0, 2)
        mixed_body = r_mixed.json()

        max20_urls = [f"https://www.site-{i}.example/" for i in range(20)]
        t_b20 = time.perf_counter()
        r_20 = client.post("/api/v1/scan/batch", json={"urls": max20_urls})
        assert r_20.status_code == 200
        max20_http_ms = round((time.perf_counter() - t_b20) * 1000.0, 2)
        max20_body = r_20.json()

        rss_end = _rss_mb()
        model_load_count = container.inference_service.load_count

    block6_ref = {}
    if BLOCK6_BENCH_PATH.exists():
        b6 = json.loads(BLOCK6_BENCH_PATH.read_text(encoding="utf-8"))
        block6_ref = {
            "block6_single_scan_mean_ms": b6["single_scan_benchmark"]["mean_ms"],
            "block6_single_scan_median_ms": b6["single_scan_benchmark"]["median_ms"],
            "block6_max20_batch_http_ms": b6["batch_scan_benchmark"]["max_20_urls_http_ms"],
            "block6_rss_after_startup_mb": b6["startup"]["rss_after_startup_mb"],
        }

    report = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "policy_version": "risk_policy_v1",
        "explanation_version": "explanation_v1",
        "model_load_count": model_load_count,
        "memory_mb": {
            "rss_before_engine_mb": rss_start,
            "rss_after_standalone_engine_mb": rss_after_engine,
            "standalone_engine_delta_mb": round(rss_after_engine - rss_start, 2),
            "engine_init_ms": engine_init_ms,
            "rss_after_full_startup_mb": rss_after_startup,
            "rss_after_benchmarks_mb": rss_end,
        },
        "synthesis_microbenchmark_200_runs_ms": {
            "evidence_normalization_mean_ms": round(statistics.mean(micro_norm), 4),
            "evidence_normalization_median_ms": round(statistics.median(micro_norm), 4),
            "decision_policy_mean_ms": round(statistics.mean(micro_policy), 4),
            "decision_policy_median_ms": round(statistics.median(micro_policy), 4),
            "explanation_generation_mean_ms": round(statistics.mean(micro_expl), 4),
            "explanation_generation_median_ms": round(statistics.median(micro_expl), 4),
            "total_synthesis_mean_ms": round(statistics.mean(micro_total), 4),
            "total_synthesis_median_ms": round(statistics.median(micro_total), 4),
            "total_synthesis_max_ms": round(max(micro_total), 4),
        },
        "live_10_url_comparison": {
            "count": len(BLOCK6_SAME_10_URLS),
            "block7_single_scan_mean_ms": round(statistics.mean(ten_http_ms), 2),
            "block7_single_scan_median_ms": round(statistics.median(ten_http_ms), 2),
            "block7_single_scan_min_ms": round(min(ten_http_ms), 2),
            "block7_single_scan_max_ms": round(max(ten_http_ms), 2),
            "mean_evidence_normalization_ms": round(statistics.mean(ten_norm_ms), 4),
            "mean_decision_policy_ms": round(statistics.mean(ten_policy_ms), 4),
            "mean_explanation_generation_ms": round(statistics.mean(ten_expl_ms), 4),
            "mean_total_synthesis_ms": round(statistics.mean(ten_synth_ms), 4),
            **block6_ref,
        },
        "batch_benchmarks": {
            "mixed_5_urls_http_ms": mixed_http_ms,
            "mixed_5_urls_verdicts": [
                it["final_assessment"]["verdict"] for it in mixed_body["items"]
            ],
            "max_20_urls_http_ms": max20_http_ms,
            "max_20_urls_ms_per_url": round(max20_http_ms / 20.0, 2),
            "max_20_urls_succeeded": max20_body["succeeded_count"],
        },
        "flagship_cases": flagship_records,
    }

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Wrote benchmark report to {OUTPUT_PATH}")
    print(
        json.dumps(
            {
                "memory_mb": report["memory_mb"],
                "synthesis_microbenchmark_200_runs_ms": report["synthesis_microbenchmark_200_runs_ms"],
                "live_10_url_comparison": report["live_10_url_comparison"],
                "batch_benchmarks": report["batch_benchmarks"],
                "model_load_count": model_load_count,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
