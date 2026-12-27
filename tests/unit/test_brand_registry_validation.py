"""Unit and data-integrity tests for WebKnit Block 5 static brand and hosting registries."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from backend.app.services.domain_intelligence import (
    AnalysisStatus,
    MatchPolicy,
    VerificationStatus,
    analyze_url,
    load_brand_registry,
    load_shared_hosting_registry,
)
from backend.app.services.domain_intelligence.brand_registry import (
    DEFAULT_REGISTRY_DIR,
    DEFAULT_SHARED_HOSTING_PATH,
    DEFAULT_VERIFIED_BRANDS_PATH,
)
from backend.app.services.domain_intelligence.schemas import (
    BrandRegistryDocument,
    SharedHostingRegistryDocument,
)
from ml.data.data_validation import compute_file_sha256
from ml.data.domain_extraction import INCLUDE_PSL_PRIVATE_DOMAINS

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CANDIDATES_REVIEW_PATH = DEFAULT_REGISTRY_DIR / "brand_candidates_review.json"
SPLIT_MANIFEST_V1_PATH = PROJECT_ROOT / "data" / "manifests" / "splits" / "split_manifest_v1.parquet"
EXPECTED_SPLIT_V1_SHA256 = "b91034534acd3a022c2497bbbf265edce97b3f2439856bacbbae9a6c04e0a958"


@pytest.mark.unit
@pytest.mark.data
def test_verified_brand_registry_integrity_and_coverage() -> None:
    """Validate active brand registry schema, uniqueness, primary sources, and target size."""
    registry = load_brand_registry(DEFAULT_VERIFIED_BRANDS_PATH)
    orgs = registry.document.organizations

    # Target range: 40-60 independently verified organisations
    assert 40 <= len(orgs) <= 60

    brand_ids = [org.brand_id for org in orgs]
    assert len(brand_ids) == len(set(brand_ids)), "Brand IDs must be unique"

    all_hostnames: list[str] = []
    for org in orgs:
        assert org.display_name.strip()
        assert org.aliases
        for dom in org.official_domains:
            assert dom.verification_status == VerificationStatus.VERIFIED
            assert dom.official_url.startswith("https://")
            assert dom.source_url.startswith("https://")
            assert "*" not in dom.hostname
            assert dom.hostname == dom.hostname.lower()
            assert dom.last_reviewed_at >= dom.verified_at
            assert dom.match_policy in {
                MatchPolicy.EXACT_ONLY,
                MatchPolicy.EXACT_AND_WWW,
                MatchPolicy.EXACT_AND_VERIFIED_SUBDOMAINS,
            }
            all_hostnames.append(dom.hostname)

    assert len(all_hostnames) == len(set(all_hostnames)), "Official hostnames must be unique"

    # Original 10 organisations must all be present and revalidated
    expected_original_10 = {
        "paypal",
        "google",
        "microsoft",
        "apple",
        "amazon",
        "github",
        "netflix",
        "linkedin",
        "jpmorgan_chase",
        "valve_steam",
    }
    assert expected_original_10.issubset(set(brand_ids))


@pytest.mark.unit
def test_registry_schema_rejects_unverified_wildcards_duplicates_and_http() -> None:
    """Ensure Pydantic validation strictly blocks unsafe or unverified registry entries."""
    base_data = json.loads(DEFAULT_VERIFIED_BRANDS_PATH.read_text(encoding="utf-8"))

    # 1. Reject pending_review / unverified / deprecated in active verified_brands.json
    for bad_status in ("pending_review", "unverified", "deprecated"):
        mutated = copy.deepcopy(base_data)
        mutated["organizations"][0]["official_domains"][0]["verification_status"] = bad_status
        with pytest.raises(ValidationError):
            BrandRegistryDocument.model_validate(mutated)

    # 2. Reject wildcard domain
    mutated = copy.deepcopy(base_data)
    mutated["organizations"][0]["official_domains"][0]["hostname"] = "*.paypal.com"
    with pytest.raises(ValidationError):
        BrandRegistryDocument.model_validate(mutated)

    # 3. Reject non-HTTPS official_url or source_url
    mutated = copy.deepcopy(base_data)
    mutated["organizations"][0]["official_domains"][0]["official_url"] = "http://paypal.com"
    with pytest.raises(ValidationError):
        BrandRegistryDocument.model_validate(mutated)

    mutated = copy.deepcopy(base_data)
    mutated["organizations"][0]["official_domains"][0]["source_url"] = "http://example.com"
    with pytest.raises(ValidationError):
        BrandRegistryDocument.model_validate(mutated)

    # 4. Reject duplicate brand_id
    mutated = copy.deepcopy(base_data)
    mutated["organizations"][1]["brand_id"] = mutated["organizations"][0]["brand_id"]
    with pytest.raises(ValidationError):
        BrandRegistryDocument.model_validate(mutated)

    # 5. Reject duplicate official hostname across organisations
    mutated = copy.deepcopy(base_data)
    mutated["organizations"][1]["official_domains"][0]["hostname"] = mutated["organizations"][0][
        "official_domains"
    ][0]["hostname"]
    with pytest.raises(ValidationError):
        BrandRegistryDocument.model_validate(mutated)


@pytest.mark.unit
@pytest.mark.data
def test_review_queue_candidates_never_match_as_verified_official_domains() -> None:
    """Confirm pending, unverified, and rejected candidates never produce official matches."""
    assert CANDIDATES_REVIEW_PATH.exists()
    review_data = json.loads(CANDIDATES_REVIEW_PATH.read_text(encoding="utf-8"))

    non_active_hosts: list[str] = []
    for item in review_data["pending_domains_for_existing_brands"]:
        assert item["verification_status"] == "pending_review"
        non_active_hosts.append(item["candidate_hostname"])
    for item in review_data["unverified_candidate_organizations"]:
        assert item["verification_status"] == "unverified"
        non_active_hosts.extend(item["candidate_hostnames"])
    for item in review_data["rejected_from_official_brand_registry"]:
        non_active_hosts.append(item["hostname"])

    assert len(non_active_hosts) >= 20
    for host in non_active_hosts:
        resp = analyze_url(f"https://{host}/")
        assert resp.official_domain.status != AnalysisStatus.VERIFIED, (
            f"Non-active candidate {host!r} must never produce a verified official-domain match"
        )


@pytest.mark.unit
@pytest.mark.data
def test_shared_hosting_registry_integrity_and_separation() -> None:
    """Validate shared_hosting_providers.json and ensure multi-tenant suffixes stay separate."""
    hosting_reg = load_shared_hosting_registry(DEFAULT_SHARED_HOSTING_PATH)
    brand_reg = load_brand_registry(DEFAULT_VERIFIED_BRANDS_PATH)

    providers = hosting_reg.document.providers
    assert len(providers) >= 18

    # Revalidate raw JSON cleanly
    raw = json.loads(DEFAULT_SHARED_HOSTING_PATH.read_text(encoding="utf-8"))
    SharedHostingRegistryDocument.model_validate(raw)

    for prov in providers:
        assert prov.official_documentation_url.startswith("https://")
        assert prov.user_controlled_content is True
        for suf in prov.hosted_suffixes:
            assert suf not in brand_reg.exact_hostname_map, (
                f"Multi-tenant suffix {suf!r} must not appear in verified_brands.json"
            )


@pytest.mark.unit
def test_registry_caching_returns_identical_instances() -> None:
    """Verify registries are loaded and validated once in memory."""
    reg1 = load_brand_registry(DEFAULT_VERIFIED_BRANDS_PATH)
    reg2 = load_brand_registry(DEFAULT_VERIFIED_BRANDS_PATH)
    assert reg1 is reg2

    h1 = load_shared_hosting_registry(DEFAULT_SHARED_HOSTING_PATH)
    h2 = load_shared_hosting_registry(DEFAULT_SHARED_HOSTING_PATH)
    assert h1 is h2


@pytest.mark.data
def test_psl_excludes_private_domains() -> None:
    assert INCLUDE_PSL_PRIVATE_DOMAINS is False


@pytest.mark.data
def test_private_split_manifest_remains_immutable() -> None:
    if not SPLIT_MANIFEST_V1_PATH.exists():
        pytest.skip("Restore the private split manifest to verify its checksum.")
    assert SPLIT_MANIFEST_V1_PATH.exists()
    assert compute_file_sha256(SPLIT_MANIFEST_V1_PATH) == EXPECTED_SPLIT_V1_SHA256
