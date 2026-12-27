"""Reproducible offline audit and performance benchmark script for Block 5 Domain Intelligence.

Runs structured offline test batteries across:
    1. Registry coverage & provenance statistics.
    2. Official exact-domain and strict-subdomain matching.
    3. Typosquatting & brand-impersonation detection (reserved .example test cases).
    4. IDN, Punycode, mixed-script, and UTS #39 confusable detection.
    5. Shared-hosting & multi-tenant classification.
    6. False-positive resistance battery (paths, queries, unrelated words, short aliases,
       generic English terms, legitimate IDNs).
    7. Offline synchronous latency benchmark (per-category & 1,000-URL real corpus sample).

Writes machine-readable results to ``research/metrics/domain_intelligence_audit_v1.json``
so every Block 5 report cites verified executed outputs rather than hand-crafted numbers.
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pandas as pd

from backend.app.services.domain_intelligence import (
    AnalysisStatus,
    DomainIntelligenceService,
    HostingClassification,
)
from backend.app.services.domain_intelligence.brand_registry import (
    DEFAULT_REGISTRY_DIR,
    DEFAULT_SHARED_HOSTING_PATH,
    DEFAULT_VERIFIED_BRANDS_PATH,
)

OUTPUT_JSON_PATH = PROJECT_ROOT / "research" / "metrics" / "domain_intelligence_audit_v1.json"
CANDIDATES_PATH = DEFAULT_REGISTRY_DIR / "brand_candidates_review.json"
SPLIT_MANIFEST_PATH = PROJECT_ROOT / "data" / "manifests" / "splits" / "split_manifest_v1.parquet"


def main() -> None:
    t0 = time.perf_counter()
    service = DomainIntelligenceService()
    init_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    brand_doc = service.brand_registry.document
    hosting_doc = service.hosting_registry.document
    review_doc = json.loads(CANDIDATES_PATH.read_text(encoding="utf-8"))

    # 1. Registry summary statistics
    cat_counts = Counter(org.category for org in brand_doc.organizations)
    region_counts = Counter(org.region for org in brand_doc.organizations)
    role_counts = Counter(
        dom.domain_role for org in brand_doc.organizations for dom in org.official_domains
    )
    policy_counts = Counter(
        str(dom.match_policy) for org in brand_doc.organizations for dom in org.official_domains
    )
    total_domains = sum(len(org.official_domains) for org in brand_doc.organizations)

    registry_stats = {
        "registry_version": brand_doc.registry_version,
        "active_verified_organizations": len(brand_doc.organizations),
        "verified_official_domains": total_domains,
        "pending_review_domains": len(review_doc["pending_domains_for_existing_brands"]),
        "unverified_candidate_organizations": len(review_doc["unverified_candidate_organizations"]),
        "rejected_from_official_brand_registry": len(review_doc["rejected_from_official_brand_registry"]),
        "verified_shared_hosting_providers": len(hosting_doc.providers),
        "shared_hosting_suffix_count": sum(len(p.hosted_suffixes) for p in hosting_doc.providers),
        "categories": dict(sorted(cat_counts.items())),
        "regions": dict(sorted(region_counts.items())),
        "domain_roles": dict(sorted(role_counts.items())),
        "match_policies": dict(sorted(policy_counts.items())),
        "service_cold_init_ms": init_ms,
    }

    # 2. Official-domain & subdomain battery
    official_cases = [
        ("https://paypal.com/", "paypal", "brand_exact_match"),
        ("https://www.paypal.com/login", "paypal", "brand_official_subdomain_match"),
        ("https://PAYPAL.COM.:443/account", "paypal", "brand_exact_match"),
        ("https://accounts.google.com/signin", "google", "brand_official_subdomain_match"),
        ("https://login.microsoftonline.com/common", "microsoft", "brand_official_subdomain_match"),
        ("https://www.icloud.com/mail", "apple", "brand_official_subdomain_match"),
        ("https://console.aws.amazon.com/s3", "amazon", "brand_official_subdomain_match"),
        ("https://github.com/org/repo", "github", "brand_exact_match"),
        ("https://sbi.bank.in/", "sbi", "brand_exact_match"),
        ("https://onlinesbi.sbi.bank.in/retail", "sbi", "brand_official_subdomain_match"),
        ("https://www.hdfc.bank.in/", "hdfc_bank", "brand_official_subdomain_match"),
        ("https://www.icicibank.com/", "icici_bank", "brand_official_subdomain_match"),
        ("https://www.bhimupi.org.in/", "npci", "brand_official_subdomain_match"),
        ("https://myaadhaar.uidai.gov.in/", "uidai", "brand_official_subdomain_match"),
        ("https://www.digilocker.gov.in/", "digilocker", "brand_official_subdomain_match"),
        ("https://www.paypal.me/handle", "paypal", "brand_official_subdomain_match"),
    ]
    official_results = []
    for url, exp_brand, exp_cat in official_cases:
        r = service.analyze(url)
        passed = (
            r.official_domain.status == AnalysisStatus.VERIFIED
            and r.official_domain.brand_id == exp_brand
            and str(r.official_domain.evidence_category) == exp_cat
        )
        official_results.append(
            {
                "url": url,
                "expected_brand": exp_brand,
                "actual_brand": r.official_domain.brand_id,
                "match_type": r.official_domain.match_type,
                "category": str(r.primary_evidence_category),
                "passed": passed,
            }
        )

    # 3. Lookalike & brand impersonation battery (reserved .example domains)
    lookalike_cases = [
        ("https://paypal-secure-login.example/", "paypal", "possible_brand_impersonation"),
        ("https://apple-account-verify.example/", "apple", "possible_brand_impersonation"),
        ("https://sbi-kyc-update.example/", "sbi", "possible_brand_impersonation"),
        ("https://hdfc-netbanking-verify.example/", "hdfc_bank", "possible_brand_impersonation"),
        ("https://pay-pal.example/login", "paypal", "possible_brand_impersonation"),
        ("https://micro-soft.example/auth", "microsoft", "possible_brand_impersonation"),
        ("https://paypal.com.attacker.example/login", "paypal", "possible_brand_impersonation"),
        ("https://paypal.com@attacker.example/login", "paypal", "possible_brand_impersonation"),
        ("https://paypal.attacker.example/signin", "paypal", "possible_brand_impersonation"),
        ("https://hdfc-login.pages.dev/verify", "hdfc_bank", "possible_brand_impersonation"),
        ("https://paypa1.example/login", "paypal", "possible_brand_lookalike"),
        ("https://micros0ft.example/auth", "microsoft", "possible_brand_lookalike"),
        ("https://amaz0n.example/orders", "amazon", "possible_brand_lookalike"),
        ("https://paypl.example/", "paypal", "possible_brand_lookalike"),
        ("https://payppal.example/", "paypal", "possible_brand_lookalike"),
        ("https://payapl.example/", "paypal", "possible_brand_lookalike"),
        ("https://goolge.example/", "google", "possible_brand_lookalike"),
        ("https://flpikart.example/", "flipkart", "possible_brand_lookalike"),
    ]
    lookalike_results = []
    for url, exp_brand, exp_cat in lookalike_cases:
        r = service.analyze(url)
        all_cands = r.brand_analysis.possible_impersonations + r.brand_analysis.possible_lookalikes
        hit = next((c for c in all_cands if c.brand_id == exp_brand), None)
        passed = hit is not None and str(r.primary_evidence_category) == exp_cat
        lookalike_results.append(
            {
                "url": url,
                "expected_brand": exp_brand,
                "expected_category": exp_cat,
                "actual_category": str(r.primary_evidence_category),
                "reason_code": hit.reason_code if hit else None,
                "edit_distance": hit.edit_distance if hit else None,
                "similarity": hit.normalized_similarity if hit else None,
                "passed": passed,
            }
        )

    # 4. IDN, Punycode & Homoglyph battery
    idn_cases = [
        ("https://paypal.com/", False, False, False, "ascii_official"),
        ("https://p\u0430ypal.com/login", True, True, True, "mixed_script_cyrillic_a"),
        ("https://xn--pypal-4ve.com/login", True, True, True, "punycode_cyrillic_a"),
        ("https://\u0430\u0440\u0440le.example/", True, True, True, "mixed_script_apple"),
        ("https://\u0430\u0440\u0440\u04cf\u0435.example/", True, False, True, "whole_script_cyrillic_apple"),
        ("https://m\u00fcnchen.de/", True, False, False, "legitimate_german_idn"),
        ("https://\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444/", True, False, False, "legitimate_cyrillic_idn"),
        ("https://\u0909\u0926\u093e\u0939\u0930\u0923.\u092d\u093e\u0930\u0924/", True, False, False, "legitimate_devanagari_idn"),
        ("https://\u4f8b\u3048.jp/", True, False, False, "legitimate_japanese_idn"),
        ("https://xn--invalid---punycode.example/", True, False, False, "malformed_punycode"),
    ]
    idn_results = []
    for url, exp_puny, exp_mixed, exp_conf, label in idn_cases:
        r = service.analyze(url)
        passed = (
            r.idn_analysis.is_punycode == exp_puny
            and r.idn_analysis.has_mixed_scripts == exp_mixed
            and r.idn_analysis.is_confusable_with_verified_brand == exp_conf
            and (r.idn_analysis.status == AnalysisStatus.INVALID_INPUT if label == "malformed_punycode" else True)
        )
        idn_results.append(
            {
                "case": label,
                "url": url,
                "ascii_hostname": r.idn_analysis.ascii_hostname,
                "unicode_hostname": r.idn_analysis.unicode_hostname,
                "is_punycode": r.idn_analysis.is_punycode,
                "scripts_detected": r.idn_analysis.scripts_detected,
                "has_mixed_scripts": r.idn_analysis.has_mixed_scripts,
                "is_confusable": r.idn_analysis.is_confusable_with_verified_brand,
                "confusable_brands": [c.brand_id for c in r.idn_analysis.possible_confusables],
                "idna_error": r.idn_analysis.idna_error,
                "passed": passed,
            }
        )

    # 5. Shared-hosting battery
    shared_cases = [
        ("https://alice.github.io/portfolio", True, "user_controlled_tenant", "github_pages"),
        ("https://example.pages.dev/", True, "user_controlled_tenant", "cloudflare_pages"),
        ("https://project.vercel.app/", True, "user_controlled_tenant", "vercel"),
        ("https://customer.myshopify.com/", True, "user_controlled_tenant", "shopify"),
        ("https://blog.example.blogspot.com/", True, "user_controlled_tenant", "blogger"),
        ("https://sample.web.app/", True, "user_controlled_tenant", "firebase_hosting"),
        ("https://example.onrender.com/", True, "user_controlled_tenant", "render"),
        ("https://bucket.s3.amazonaws.com/file.html", True, "user_controlled_tenant", "aws_hosting"),
        ("https://bucket.s3.us-east-1.amazonaws.com/file.html", True, "user_controlled_tenant", "aws_hosting"),
        ("https://d111111abcdef8.cloudfront.net/", True, "user_controlled_tenant", "aws_cloudfront"),
        ("https://myapp.azurewebsites.net/", True, "user_controlled_tenant", "azure_app_service"),
        ("https://myblog.wordpress.com/", True, "user_controlled_tenant", "wordpress_com"),
        ("https://www.wordpress.com/", False, "official_provider_root", "wordpress_com"),
        ("https://github.com/", False, "official_provider_root", "github_pages"),
        ("https://vercel.com/", False, "official_provider_root", "vercel"),
        ("https://unrelated-custom.example/", False, "unknown_or_custom_domain", None),
    ]
    shared_results = []
    for url, exp_shared, exp_cls, exp_prov in shared_cases:
        r = service.analyze(url)
        passed = (
            r.hosting_analysis.is_shared_hosting == exp_shared
            and str(r.hosting_analysis.hosting_classification) == exp_cls
            and r.hosting_analysis.provider_id == exp_prov
            and (r.official_domain.status != AnalysisStatus.VERIFIED if exp_cls == "user_controlled_tenant" else True)
        )
        shared_results.append(
            {
                "url": url,
                "is_shared_hosting": r.hosting_analysis.is_shared_hosting,
                "classification": str(r.hosting_analysis.hosting_classification),
                "provider_id": r.hosting_analysis.provider_id,
                "tenant_domain": r.hosting_analysis.tenant_domain,
                "content_trust": str(r.hosting_analysis.content_trust),
                "passed": passed,
            }
        )

    # 6. False-positive battery (25 non-impersonating URLs)
    fp_cases = [
        ("https://example.com/articles/paypal-security-guide", "path_mention_only"),
        ("https://example.com/search?brand=microsoft", "query_mention_only"),
        ("https://example.com/news/hdfc-quarterly-results", "path_mention_only_indian_bank"),
        ("https://example.com/compare?service=flipkart&alt=amazon", "query_multi_brand_mention"),
        ("https://pineapple.example/", "unrelated_word_containing_apple"),
        ("https://purchase.example/", "unrelated_word_containing_chase"),
        ("https://steamboat.example/tours", "unrelated_word_containing_steam"),
        ("https://visited.example/x/vi/notes", "short_aliases_in_words_and_path"),
        ("https://viva.example/?x=1&vi=2", "short_alias_query_params"),
        ("https://exit.example/", "short_alias_x_unrelated"),
        ("https://video.example/watch", "short_alias_vi_unrelated"),
        ("https://greenapples.example/orchard", "generic_apple_compound"),
        ("https://apple-orchard.example/fresh-apple-pie", "generic_apple_hyphen_nonsecurity"),
        ("https://visa-travel-blog.example/tips", "generic_visa_hyphen_nonsecurity"),
        ("https://ample.example/", "near_generic_apple_5char"),
        ("https://apply.example/", "near_generic_apple_5char"),
        ("https://phase.example/", "near_generic_chase_5char"),
        ("https://stream.example/", "near_generic_steam_5char"),
        ("https://user.example/", "near_short_uber_4char"),
        ("https://beta.example/", "near_short_meta_4char"),
        ("https://python.org/docs/", "unrelated_legit_org"),
        ("https://m\u00fcnchen.de/", "legit_idn_german"),
        ("https://\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444/", "legit_idn_cyrillic"),
        ("https://\u0909\u0926\u093e\u0939\u0930\u0923.\u092d\u093e\u0930\u0924/", "legit_idn_devanagari"),
        ("https://\u4f8b\u3048.jp/", "legit_idn_japanese"),
    ]
    fp_results = []
    fp_count = 0
    for url, category in fp_cases:
        r = service.analyze(url)
        has_fp = bool(
            r.brand_analysis.possible_impersonations
            or r.brand_analysis.possible_lookalikes
            or r.idn_analysis.is_confusable_with_verified_brand
            or r.idn_analysis.has_mixed_scripts
        )
        if has_fp:
            fp_count += 1
        fp_results.append(
            {
                "url": url,
                "test_type": category,
                "primary_category": str(r.primary_evidence_category),
                "mentions": [(m.brand_id, m.location) for m in r.brand_analysis.brand_mentions],
                "false_positive": has_fp,
            }
        )

    # 7. Performance benchmark on deterministic 1,000-URL real sample from Block 3 held-out test split
    perf_summary: dict = {}
    if SPLIT_MANIFEST_PATH.exists():
        df = pd.read_parquet(SPLIT_MANIFEST_PATH, columns=["original_url", "split", "standard_label"])
        test_df = df[df["split"] == "test"].sample(n=1000, random_state=42)
        sample_urls = test_df["original_url"].astype(str).tolist()
        sample_labels = test_df["standard_label"].astype(int).tolist()

        # Warm caches
        for u in sample_urls[:20]:
            service.analyze(u)

        latencies_ms: list[float] = []
        cat_dist_legit: Counter[str] = Counter()
        cat_dist_phish: Counter[str] = Counter()
        shared_hosting_hits = {"legit": 0, "phish": 0}
        t_batch_start = time.perf_counter()
        for u, lbl in zip(sample_urls, sample_labels, strict=True):
            t_s = time.perf_counter()
            res = service.analyze(u)
            latencies_ms.append((time.perf_counter() - t_s) * 1000.0)
            cat_str = str(res.primary_evidence_category)
            if lbl == 0:
                cat_dist_legit[cat_str] += 1
                if res.hosting_analysis.hosting_classification == HostingClassification.USER_CONTROLLED_TENANT:
                    shared_hosting_hits["legit"] += 1
            else:
                cat_dist_phish[cat_str] += 1
                if res.hosting_analysis.hosting_classification == HostingClassification.USER_CONTROLLED_TENANT:
                    shared_hosting_hits["phish"] += 1
        total_batch_ms = (time.perf_counter() - t_batch_start) * 1000.0

        sorted_lat = sorted(latencies_ms)
        perf_summary = {
            "sample_size": len(sample_urls),
            "sample_source": "split_manifest_v1.parquet (test split, seed=42)",
            "total_batch_ms": round(total_batch_ms, 2),
            "mean_ms_per_url": round(statistics.mean(latencies_ms), 4),
            "median_ms_per_url": round(statistics.median(latencies_ms), 4),
            "p95_ms_per_url": round(sorted_lat[int(0.95 * len(sorted_lat))], 4),
            "p99_ms_per_url": round(sorted_lat[int(0.99 * len(sorted_lat))], 4),
            "max_ms_per_url": round(max(latencies_ms), 4),
            "throughput_urls_per_sec": round(len(sample_urls) / (total_batch_ms / 1000.0), 1),
            "legit_sample_count": sum(cat_dist_legit.values()),
            "phish_sample_count": sum(cat_dist_phish.values()),
            "legit_category_counts": dict(cat_dist_legit),
            "phish_category_counts": dict(cat_dist_phish),
            "shared_hosting_tenant_hits": shared_hosting_hits,
        }

    # Also measure verified-official fast-path latency (short-circuit)
    fast_urls = [c[0] for c in official_cases]
    fast_lats = []
    for _ in range(50):
        for u in fast_urls:
            t_s = time.perf_counter()
            service.analyze(u)
            fast_lats.append((time.perf_counter() - t_s) * 1000.0)
    perf_summary["official_short_circuit_mean_ms"] = round(statistics.mean(fast_lats), 4)
    perf_summary["official_short_circuit_p95_ms"] = round(sorted(fast_lats)[int(0.95 * len(fast_lats))], 4)

    audit_payload = {
        "schema_version": "1.0",
        "analyzer_version": "1.0.0",
        "verified_brands_path": str(DEFAULT_VERIFIED_BRANDS_PATH.relative_to(PROJECT_ROOT)),
        "shared_hosting_path": str(DEFAULT_SHARED_HOSTING_PATH.relative_to(PROJECT_ROOT)),
        "registry_stats": registry_stats,
        "official_matching": {
            "total": len(official_results),
            "passed": sum(1 for r in official_results if r["passed"]),
            "cases": official_results,
        },
        "lookalike_detection": {
            "total": len(lookalike_results),
            "passed": sum(1 for r in lookalike_results if r["passed"]),
            "cases": lookalike_results,
        },
        "idn_analysis": {
            "total": len(idn_results),
            "passed": sum(1 for r in idn_results if r["passed"]),
            "cases": idn_results,
        },
        "shared_hosting": {
            "total": len(shared_results),
            "passed": sum(1 for r in shared_results if r["passed"]),
            "cases": shared_results,
        },
        "false_positive_battery": {
            "total": len(fp_results),
            "false_positives": fp_count,
            "false_positive_rate_pct": round((fp_count / len(fp_results)) * 100.0, 2),
            "cases": fp_results,
        },
        "performance_benchmark": perf_summary,
    }

    OUTPUT_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_JSON_PATH.write_text(
        json.dumps(audit_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"Wrote audit metrics to {OUTPUT_JSON_PATH}")
    print(
        f"Official: {audit_payload['official_matching']['passed']}/{audit_payload['official_matching']['total']} | "
        f"Lookalike: {audit_payload['lookalike_detection']['passed']}/{audit_payload['lookalike_detection']['total']} | "
        f"IDN: {audit_payload['idn_analysis']['passed']}/{audit_payload['idn_analysis']['total']} | "
        f"SharedHosting: {audit_payload['shared_hosting']['passed']}/{audit_payload['shared_hosting']['total']} | "
        f"FP Battery: {fp_count}/{len(fp_results)} FPs"
    )
    print(
        f"Perf (1,000 test URLs): mean={perf_summary.get('mean_ms_per_url')} ms/URL, "
        f"p95={perf_summary.get('p95_ms_per_url')} ms, "
        f"official_fastpath={perf_summary.get('official_short_circuit_mean_ms')} ms, "
        f"throughput={perf_summary.get('throughput_urls_per_sec')} URLs/s"
    )
    print("Legit 1k sample categories:", perf_summary.get("legit_category_counts"))
    print("Phish 1k sample categories:", perf_summary.get("phish_category_counts"))


if __name__ == "__main__":
    main()
