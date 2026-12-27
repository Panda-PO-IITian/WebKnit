"""Validation utilities for checksums, manifests, schemas, and grouped splits."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pandas as pd

REQUIRED_MANIFEST_FILES = (
    "dataset_catalog.json",
    "dataset_checksums.sha256",
    "label_mappings.json",
    "source_lineage.json",
    "data_quality_summary.json",
)

REQUIRED_CANDIDATE_COLUMNS = (
    "dataset_id",
    "source_version",
    "original_record_id",
    "original_label",
    "standard_label",
    "original_url",
    "normalized_url",
    "url_fingerprint",
    "hostname",
    "registrable_domain",
    "collection_timestamp",
    "source_provenance",
)


def compute_file_sha256(path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def write_checksum_manifest(
    project_root: Path,
    file_paths: list[Path],
    output_path: Path,
) -> dict[str, str]:
    """Write standard ``<sha256>  <relative_posix_path>`` checksum file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    mapping: dict[str, str] = {}
    lines: list[str] = []
    for path in sorted(file_paths, key=lambda p: p.relative_to(project_root).as_posix()):
        rel = path.relative_to(project_root).as_posix()
        sha = compute_file_sha256(path)
        mapping[rel] = sha
        lines.append(f"{sha}  {rel}")
    output_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return mapping


def verify_checksum_manifest(
    project_root: Path,
    checksum_file: Path,
) -> dict[str, Any]:
    """Verify every SHA-256 entry in ``dataset_checksums.sha256`` against disk."""
    if not checksum_file.exists():
        return {"valid": False, "checked": 0, "mismatches": [], "missing_files": [str(checksum_file)]}

    checked = 0
    mismatches: list[dict[str, str]] = []
    missing_files: list[str] = []

    for raw_line in checksum_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            mismatches.append({"file": line, "expected": "valid_line", "actual": "malformed_line"})
            continue
        expected_sha, rel_path = parts[0].strip(), parts[1].strip()
        target = project_root / rel_path
        if not target.exists():
            missing_files.append(rel_path)
            continue
        actual_sha = compute_file_sha256(target)
        checked += 1
        if actual_sha.lower() != expected_sha.lower():
            mismatches.append({"file": rel_path, "expected": expected_sha, "actual": actual_sha})

    return {
        "valid": checked > 0 and not mismatches and not missing_files,
        "checked": checked,
        "mismatches": mismatches,
        "missing_files": missing_files,
    }


def validate_manifest_directory(manifests_dir: Path) -> dict[str, Any]:
    """Validate existence and JSON parseability of all required manifests."""
    results: dict[str, Any] = {"valid": True, "files": {}}
    for fname in REQUIRED_MANIFEST_FILES:
        fpath = manifests_dir / fname
        if not fpath.exists():
            results["valid"] = False
            results["files"][fname] = {"exists": False, "valid": False, "error": "missing"}
            continue
        if fname.endswith(".json"):
            try:
                data = json.loads(fpath.read_text(encoding="utf-8"))
                results["files"][fname] = {
                    "exists": True,
                    "valid": isinstance(data, (dict, list)) and len(data) > 0,
                    "top_level_keys": list(data.keys()) if isinstance(data, dict) else len(data),
                }
                if not results["files"][fname]["valid"]:
                    results["valid"] = False
            except Exception as exc:
                results["valid"] = False
                results["files"][fname] = {"exists": True, "valid": False, "error": str(exc)}
        else:
            lines = [ln for ln in fpath.read_text(encoding="utf-8").splitlines() if ln.strip()]
            ok = len(lines) > 0
            results["files"][fname] = {"exists": True, "valid": ok, "entry_count": len(lines)}
            if not ok:
                results["valid"] = False
    return results


def validate_candidate_dataset_frame(df: pd.DataFrame) -> dict[str, Any]:
    """Validate required provenance columns, standardized labels, and zero unresolved conflicts."""
    missing_cols = [c for c in REQUIRED_CANDIDATE_COLUMNS if c not in df.columns]
    if missing_cols:
        return {
            "valid": False,
            "missing_columns": missing_cols,
            "invalid_labels": None,
            "unresolved_conflict_urls": None,
            "duplicate_canonical_urls": None,
        }

    invalid_labels = int((~df["standard_label"].isin([0, 1])).sum())
    dup_mask = df.duplicated(subset=["url_fingerprint"], keep=False)
    dup_canon = int(df["url_fingerprint"].duplicated().sum())
    if dup_canon > 0:
        fp_lbl = df.loc[dup_mask, ["url_fingerprint", "standard_label"]].drop_duplicates()
        unresolved_conflicts = int((fp_lbl["url_fingerprint"].value_counts() > 1).sum())
    else:
        unresolved_conflicts = 0

    return {
        "valid": invalid_labels == 0 and unresolved_conflicts == 0 and dup_canon == 0,
        "missing_columns": [],
        "row_count": int(len(df)),
        "invalid_labels": invalid_labels,
        "unresolved_conflict_urls": unresolved_conflicts,
        "duplicate_canonical_urls": dup_canon,
    }


def validate_grouped_split_leakage(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    group_col: str = "registrable_domain",
    url_col: str = "url_fingerprint",
) -> dict[str, Any]:
    """Assert zero registrable-domain and canonical-URL leakage across train/val/test."""
    splits = {"train": train_df, "val": val_df, "test": test_df}
    doms = {
        k: set(d for d in frame[group_col].dropna().astype(str) if d != "")
        for k, frame in splits.items()
    }
    urls = {k: set(frame[url_col].dropna().astype(str)) for k, frame in splits.items()}

    dom_overlaps = {
        "train_val": len(doms["train"] & doms["val"]),
        "train_test": len(doms["train"] & doms["test"]),
        "val_test": len(doms["val"] & doms["test"]),
    }
    url_overlaps = {
        "train_val": len(urls["train"] & urls["val"]),
        "train_test": len(urls["train"] & urls["test"]),
        "val_test": len(urls["val"] & urls["test"]),
    }
    valid = all(v == 0 for v in dom_overlaps.values()) and all(
        v == 0 for v in url_overlaps.values()
    )
    return {
        "valid": valid,
        "domain_overlaps": dom_overlaps,
        "canonical_url_overlaps": url_overlaps,
    }
