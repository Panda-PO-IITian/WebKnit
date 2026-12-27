"""Verify WebKnit data manifests, raw file SHA-256 checksums, and candidate datasets."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.data.data_validation import (
    validate_candidate_dataset_frame,
    validate_manifest_directory,
    verify_checksum_manifest,
)
from ml.data.loading import MANIFESTS_DIR, PROCESSED_DATA_DIR


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify WebKnit manifests, raw dataset SHA-256 checksums, and candidate schemas."
    )
    parser.add_argument(
        "--skip-candidates",
        action="store_true",
        help="Skip validating Parquet files under data/processed/candidate_datasets/.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    ok = True

    print("=== 1. Validating Required Manifests (data/manifests/) ===")
    manifest_res = validate_manifest_directory(MANIFESTS_DIR)
    for fname, details in manifest_res["files"].items():
        status = "PASS" if details.get("valid") else "FAIL"
        print(f"  [{status}] {fname}: {details}")
    if not manifest_res["valid"]:
        ok = False

    print("\n=== 2. Verifying Immutable Raw File SHA-256 Checksums ===")
    checksum_res = verify_checksum_manifest(
        PROJECT_ROOT, MANIFESTS_DIR / "dataset_checksums.sha256"
    )
    print(
        f"  Checked: {checksum_res['checked']} files | "
        f"Mismatches: {len(checksum_res['mismatches'])} | "
        f"Missing: {len(checksum_res['missing_files'])}"
    )
    if not checksum_res["valid"]:
        ok = False
        for m in checksum_res["mismatches"]:
            print(f"  MISMATCH: {m}")
        for mf in checksum_res["missing_files"]:
            print(f"  MISSING: {mf}")

    if not args.skip_candidates:
        print("\n=== 3. Validating Candidate Datasets (data/processed/candidate_datasets/) ===")
        cand_dir = PROCESSED_DATA_DIR / "candidate_datasets"
        cand_files = sorted(cand_dir.glob("*.parquet"))
        if not cand_files:
            print("  FAIL: No candidate dataset Parquet files found.")
            ok = False
        for pf in cand_files:
            df = pd.read_parquet(pf)
            res = validate_candidate_dataset_frame(df)
            status = "PASS" if res["valid"] else "FAIL"
            print(
                f"  [{status}] {pf.name}: rows={res.get('row_count', 0):,}, "
                f"invalid_labels={res['invalid_labels']}, "
                f"conflicts={res['unresolved_conflict_urls']}, "
                f"dup_canon={res['duplicate_canonical_urls']}"
            )
            if not res["valid"]:
                ok = False

    print("\nOVERALL MANIFEST & DATA VERIFICATION:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
