"""Prepare standardized candidate datasets, quarantined conflict tables, and sample fixtures.

Governance rules enforced:
    * Never modifies files inside ``data/raw/``.
    * Does NOT automatically merge all datasets into one combined pool.
    * Does NOT rebalance or oversample/undersample classes.
    * Quarantines every canonical URL with contradictory labels (both within-source
      and cross-source) into ``data/processed/quarantined/`` with full lineage.
    * Records exact counts, rules, and sources for every removed or quarantined row
      in ``data/manifests/preparation_log.json``.
"""

from __future__ import annotations

import argparse
import gc
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.data.data_validation import validate_candidate_dataset_frame
from ml.data.duplicate_detection import deduplicate_preserving_lineage, detect_label_conflicts
from ml.data.loading import (
    DATASET_REGISTRY,
    INTERIM_DATA_DIR,
    MANIFESTS_DIR,
    PROCESSED_DATA_DIR,
    SAMPLE_DATA_DIR,
    load_tabular_file,
)
from ml.data.source_lineage import standardize_raw_url_dataset

CANDIDATE_DIR = PROCESSED_DATA_DIR / "candidate_datasets"
QUARANTINE_DIR = PROCESSED_DATA_DIR / "quarantined"
PREP_LOG_PATH = MANIFESTS_DIR / "preparation_log.json"

CANDIDATE_EXPORT_COLUMNS = [
    "dataset_id",
    "source_file",
    "source_version",
    "original_record_id",
    "original_label",
    "standard_label",
    "original_url",
    "normalized_url",
    "url_fingerprint",
    "hostname",
    "registrable_domain",
    "suffix",
    "subdomain",
    "host_type",
    "is_ip",
    "is_punycode",
    "is_valid_url",
    "collection_timestamp",
    "source_provenance",
    "duplicate_occurrence_count",
    "contributing_datasets",
    "sample_original_record_ids",
]


def _stratified_sample(df: pd.DataFrame, max_rows: int = 200, seed: int = 42) -> pd.DataFrame:
    """Create a small deterministic sample preserving class proportions for quick inspection."""
    if len(df) <= max_rows:
        return df.copy()
    if "standard_label" in df.columns and df["standard_label"].nunique(dropna=True) > 1:
        parts = []
        counts = df["standard_label"].value_counts(dropna=True)
        for lbl, cnt in counts.items():
            k = max(1, round((cnt / len(df)) * max_rows))
            sub = df[df["standard_label"] == lbl]
            parts.append(sub.sample(n=min(k, len(sub)), random_state=seed))
        return pd.concat(parts, ignore_index=True).head(max_rows)
    return df.sample(n=max_rows, random_state=seed).reset_index(drop=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Prepare per-source candidate datasets, quarantine tables, and sample fixtures."
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Re-parse raw files into data/interim/ even if interim Parquet files already exist.",
    )
    parser.add_argument(
        "--sample-size",
        type=int,
        default=200,
        help="Rows per dataset for data/sample/ inspection CSVs (default: 200).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    t0 = time.perf_counter()
    INTERIM_DATA_DIR.mkdir(parents=True, exist_ok=True)
    CANDIDATE_DIR.mkdir(parents=True, exist_ok=True)
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    SAMPLE_DATA_DIR.mkdir(parents=True, exist_ok=True)

    # Step 1: Ensure every raw-URL dataset has an interim Parquet table
    slim_frames: list[pd.DataFrame] = []
    unmapped_records: list[pd.DataFrame] = []
    slim_cols = [
        "dataset_id",
        "source_file",
        "original_record_id",
        "original_url",
        "normalized_url",
        "url_fingerprint",
        "hostname",
        "registrable_domain",
        "original_label",
        "standard_label",
    ]

    raw_url_ids = [k for k, v in DATASET_REGISTRY.items() if v.has_raw_urls]
    for ds_id in raw_url_ids:
        entry = DATASET_REGISTRY[ds_id]
        interim_path = INTERIM_DATA_DIR / f"{ds_id}.parquet"
        if not interim_path.exists() or args.force:
            print(f"[interim] Standardizing {ds_id} from {entry.relative_path} ...")
            interim_df, _ = standardize_raw_url_dataset(entry, PROJECT_ROOT)
            interim_df.to_parquet(interim_path, index=False, compression="snappy")
        else:
            interim_df = pd.read_parquet(interim_path, columns=slim_cols)

        slim = interim_df[slim_cols].copy()
        slim_frames.append(slim)

        # Capture unmapped labels or empty URLs explicitly
        bad_label = ~slim["standard_label"].isin([0, 1])
        empty_url = slim["normalized_url"].astype(str).str.strip() == ""
        bad_mask = bad_label | empty_url
        if bad_mask.any():
            bad_df = slim[bad_mask].copy()
            bad_df["quarantine_reason"] = [
                "unmapped_or_missing_label" if bl else "empty_url"
                for bl in bad_label[bad_mask].tolist()
            ]
            unmapped_records.append(bad_df)

        del interim_df
        gc.collect()

    # Step 2: Detect all within-source & cross-source contradictory-label canonical URLs
    print(
        "[quarantine] Detecting contradictory-label canonical URLs across all raw-URL datasets ..."
    )
    combined_slim = pd.concat(slim_frames, ignore_index=True)
    quarantine_conflicts_df, conflict_summary = detect_label_conflicts(combined_slim)
    global_conflict_fps = set(quarantine_conflicts_df["url_fingerprint"].astype(str))

    conflicts_out = QUARANTINE_DIR / "conflicting_label_urls.csv"
    quarantine_conflicts_df.to_csv(conflicts_out, index=False, encoding="utf-8")
    print(
        f"  Quarantined {len(global_conflict_fps):,} conflicting canonical URLs "
        f"({len(quarantine_conflicts_df):,} rows) -> {conflicts_out.relative_to(PROJECT_ROOT)}"
    )

    unmapped_df = (
        pd.concat(unmapped_records, ignore_index=True)
        if unmapped_records
        else pd.DataFrame(columns=[*slim_cols, "quarantine_reason"])
    )
    unmapped_out = QUARANTINE_DIR / "unmapped_or_invalid_rows.csv"
    unmapped_df.to_csv(unmapped_out, index=False, encoding="utf-8")
    print(
        f"  Quarantined {len(unmapped_df):,} unmapped-label / empty-URL rows -> "
        f"{unmapped_out.relative_to(PROJECT_ROOT)}"
    )

    del combined_slim, slim_frames
    gc.collect()

    # Step 3: Build clean, deduplicated per-source candidate Parquet files & documented sample CSVs
    prep_records: dict[str, Any] = {}
    for ds_id in raw_url_ids:
        interim_path = INTERIM_DATA_DIR / f"{ds_id}.parquet"
        interim_df = pd.read_parquet(interim_path)

        # Deduplicate per source while quarantining ANY URL involved in a cross-dataset or within-dataset conflict
        cand_df, stats = deduplicate_preserving_lineage(
            interim_df, quarantine_fps=global_conflict_fps
        )
        export_cols = [c for c in CANDIDATE_EXPORT_COLUMNS if c in cand_df.columns]
        cand_df = cand_df[export_cols].copy()

        # Validate contract before writing
        val_check = validate_candidate_dataset_frame(cand_df)
        if not val_check["valid"]:
            raise RuntimeError(f"Candidate validation failed for {ds_id}: {val_check}")

        out_path = CANDIDATE_DIR / f"{ds_id}.parquet"
        cand_df.to_parquet(out_path, index=False, compression="snappy")

        # Save small documented sample CSV for faculty inspection & tests
        sample_df = _stratified_sample(cand_df, max_rows=args.sample_size, seed=42)
        sample_path = SAMPLE_DATA_DIR / f"{ds_id}_sample.csv"
        sample_df.to_csv(sample_path, index=False, encoding="utf-8")

        prep_records[ds_id] = {
            "source_interim_path": interim_path.relative_to(PROJECT_ROOT).as_posix(),
            "candidate_parquet_path": out_path.relative_to(PROJECT_ROOT).as_posix(),
            "candidate_parquet_size_bytes": out_path.stat().st_size,
            "sample_csv_path": sample_path.relative_to(PROJECT_ROOT).as_posix(),
            "row_accounting": stats,
            "class_counts_after_preparation": {
                "legitimate_0": int((cand_df["standard_label"] == 0).sum()),
                "phishing_1": int((cand_df["standard_label"] == 1).sum()),
            },
            "validation": val_check,
        }
        print(
            f"[candidate] {ds_id}: input={stats['input_rows']:,} -> "
            f"clean_unique={stats['output_unique_canonical_rows']:,} "
            f"(collapsed_dups={stats['collapsed_same_label_duplicate_rows']:,}, "
            f"quarantined_conflicts={stats['quarantined_conflict_rows']:,}, "
            f"unmapped={stats['removed_unmapped_label_rows']:,})"
        )
        del interim_df, cand_df
        gc.collect()

    # Also export UCI 327 Historical EDA clean table + sample separately (never in URL-only candidate pool)
    uci_327 = DATASET_REGISTRY["uci_327_historical"]
    uci_327_raw = PROJECT_ROOT / uci_327.relative_path
    if uci_327_raw.exists():
        df_327, _ = load_tabular_file(uci_327_raw)
        df_327["original_label"] = df_327["Result"].astype(str)
        df_327["standard_label"] = df_327["Result"].map({1: 0, -1: 1}).astype("Int64")
        eda_out = INTERIM_DATA_DIR / "uci_327_historical_eda.parquet"
        df_327.to_parquet(eda_out, index=False, compression="snappy")
        sample_327 = _stratified_sample(df_327, max_rows=args.sample_size, seed=42)
        sample_327_path = SAMPLE_DATA_DIR / "uci_327_historical_sample.csv"
        sample_327.to_csv(sample_327_path, index=False, encoding="utf-8")
        prep_records["uci_327_historical"] = {
            "role": "historical_eda_only_not_merged",
            "interim_eda_parquet_path": eda_out.relative_to(PROJECT_ROOT).as_posix(),
            "sample_csv_path": sample_327_path.relative_to(PROJECT_ROOT).as_posix(),
            "row_count": int(len(df_327)),
            "class_counts": {
                "legitimate_0": int((df_327["standard_label"] == 0).sum()),
                "phishing_1": int((df_327["standard_label"] == 1).sum()),
            },
        }
        print(
            f"[historical] uci_327_historical: saved separate EDA Parquet ({len(df_327):,} rows) + sample"
        )

    prep_log = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "runtime_seconds": round(time.perf_counter() - t0, 2),
        "policy": {
            "raw_data_immutable": True,
            "auto_merge_all_datasets": False,
            "auto_rebalance_classes": False,
            "conflict_policy": "quarantine_all_within_and_cross_source_label_conflicts",
            "same_label_duplicate_policy": "deduplicate_per_source_preserving_occurrence_count_and_lineage",
        },
        "quarantine_files": {
            "conflicting_label_urls": conflicts_out.relative_to(PROJECT_ROOT).as_posix(),
            "conflicting_canonical_urls_count": len(global_conflict_fps),
            "conflicting_rows_count": int(len(quarantine_conflicts_df)),
            "unmapped_or_invalid_rows": unmapped_out.relative_to(PROJECT_ROOT).as_posix(),
            "unmapped_or_invalid_rows_count": int(len(unmapped_df)),
        },
        "conflict_summary": conflict_summary,
        "datasets": prep_records,
    }
    PREP_LOG_PATH.write_text(json.dumps(prep_log, indent=2), encoding="utf-8")
    print(
        f"\nPreparation finished in {prep_log['runtime_seconds']:.2f}s. Log: {PREP_LOG_PATH.relative_to(PROJECT_ROOT)}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
