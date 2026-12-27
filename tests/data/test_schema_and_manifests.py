"""Data integrity tests for schema audit, grouped-split validation, and project manifests."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from ml.data.data_validation import (
    validate_candidate_dataset_frame,
    validate_grouped_split_leakage,
    validate_manifest_directory,
    verify_checksum_manifest,
    write_checksum_manifest,
)
from ml.data.dataset_statistics import analyze_grouped_split_feasibility
from ml.data.loading import MANIFESTS_DIR, PROCESSED_DATA_DIR, PROJECT_ROOT, load_csv_dataframe
from ml.data.schema_audit import audit_dataframe_schema
from ml.data.url_normalization import normalize_url


@pytest.mark.data
def test_schema_audit_detects_missing_empty_and_malformed(tmp_path: Path) -> None:
    csv_path = tmp_path / "mini.csv"
    csv_path.write_text(
        "URL,label\n"
        "https://a.example.com,0\n"
        "https://b.example.com,1\n"
        "https://b.example.com,1\n"
        ",0\n"
        "   ,1\n"
        "https://bad.example.com,1,extra_col\n",
        encoding="utf-8",
    )
    df, info = load_csv_dataframe(csv_path)
    audit = audit_dataframe_schema(df, info, target_col="label", url_col="URL")

    assert audit["malformed_line_count"] == 1
    assert audit["has_raw_url_column"] is True
    assert audit["raw_url_column"] == "URL"
    assert audit["exact_full_row_duplicates"] == 1
    assert audit["missing_values_by_column"]["URL"] == 1
    assert audit["empty_strings_by_column"]["URL"] == 1


@pytest.mark.data
def test_checksum_manifest_roundtrip_and_tamper_detection(tmp_path: Path) -> None:
    f1 = tmp_path / "raw_a.csv"
    f1.write_text("url,label\nhttps://example.com,0\n", encoding="utf-8")
    manifest = tmp_path / "dataset_checksums.sha256"

    write_checksum_manifest(tmp_path, [f1], manifest)
    ok_res = verify_checksum_manifest(tmp_path, manifest)
    assert ok_res["valid"] is True
    assert ok_res["checked"] == 1

    # Simulate tampering with raw file
    f1.write_text("url,label\nhttps://tampered.com,1\n", encoding="utf-8")
    bad_res = verify_checksum_manifest(tmp_path, manifest)
    assert bad_res["valid"] is False
    assert len(bad_res["mismatches"]) == 1


@pytest.mark.data
def test_grouped_split_feasibility_has_zero_domain_and_url_leakage() -> None:
    rows = []
    for i in range(40):
        dom = f"site{i}.org"
        lbl = 0 if i % 2 == 0 else 1
        for j in range(3):
            u = f"https://sub.{dom}/path/{j}"
            parsed = normalize_url(u)
            rows.append(
                {
                    "url_fingerprint": parsed.url_fingerprint,
                    "registrable_domain": parsed.registrable_domain,
                    "standard_label": lbl,
                }
            )
    df = pd.DataFrame(rows)
    res = analyze_grouped_split_feasibility(df, seed=42)
    assert res["zero_leakage_verified"] is True
    assert res["feasible"] is True
    assert res["domain_overlaps"] == {"train_val": 0, "train_test": 0, "val_test": 0}
    assert res["canonical_url_overlaps"] == {"train_val": 0, "train_test": 0, "val_test": 0}

    # Explicit negative test for leakage validator
    leak = validate_grouped_split_leakage(df.iloc[:10], df.iloc[8:20], df.iloc[20:])
    assert leak["valid"] is False


@pytest.mark.data
def test_project_manifests_and_checksums_pass_verification() -> None:
    if not (MANIFESTS_DIR / "dataset_checksums.sha256").exists():
        pytest.skip("Manifests not yet generated on disk.")

    m_res = validate_manifest_directory(MANIFESTS_DIR)
    assert m_res["valid"] is True, f"Manifest validation failed: {m_res}"



@pytest.mark.data
def test_private_dataset_checksums() -> None:
    if not (PROJECT_ROOT / "data" / "raw").exists():
        pytest.skip("Restore the private raw datasets to verify their checksums.")
    c_res = verify_checksum_manifest(PROJECT_ROOT, MANIFESTS_DIR / "dataset_checksums.sha256")
    assert c_res["valid"] is True, f"Checksum validation failed: {c_res}"
    assert c_res["checked"] >= 7


@pytest.mark.data
def test_candidate_parquet_datasets_pass_contract_validation() -> None:
    cand_dir = PROCESSED_DATA_DIR / "candidate_datasets"
    parquets = sorted(cand_dir.glob("*.parquet"))
    if not parquets:
        pytest.skip("Candidate datasets not yet prepared.")

    for pf in parquets:
        df = pd.read_parquet(pf)
        res = validate_candidate_dataset_frame(df)
        assert res["valid"] is True, f"Contract failed for {pf.name}: {res}"
