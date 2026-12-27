"""Leakage-resistant domain-grouped splitting and immutable split manifest management.

Guarantees:
    * Grouping unit is the offline Public Suffix List ``registrable_domain``.
    * Zero registrable-domain overlap between train, validation, and test.
    * Zero canonical URL (``url_fingerprint``) overlap across partitions.
    * Domain-size-stratified allocation so train, val, and test match on row share
      (~70/15/15), class balance, AND domain-count/domain-size distribution.
    * Immutable split manifests stored under ``data/manifests/splits/`` so all
      models are compared on the exact same locked partitions.
"""

from __future__ import annotations

import json
import math
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from ml.data.data_validation import compute_file_sha256, validate_grouped_split_leakage
from ml.data.loading import MANIFESTS_DIR, PROCESSED_DATA_DIR, PROJECT_ROOT
from ml.features.feature_schema import FEATURE_SCHEMA_VERSION

CORPUS_VERSION = "webknit_url_corpus_v1"
SPLIT_MANIFEST_DIR = MANIFESTS_DIR / "splits"
SPLIT_MANIFEST_PARQUET = SPLIT_MANIFEST_DIR / "split_manifest_v1.parquet"
SPLIT_SUMMARY_JSON = SPLIT_MANIFEST_DIR / "split_summary_v1.json"

APPROVED_TRAINING_SOURCES: tuple[str, ...] = (
    "mendeley_phishing_2024_combined",
    "mendeley_phishing_2024_phishing_only",
    "uci_967_phiusiil",
)
EXTERNAL_EVAL_SOURCE = "mendeley_url_phish_v2"


def build_approved_corpus(
    candidate_dir: Path | None = None,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Assemble and cross-deduplicate the approved Block 3 modeling corpus (E1 + E2 + A).

    Preserves ``contributing_datasets`` provenance across sources, confirms zero
    unresolved label conflicts, and filters out invalid/ungroupable rows cleanly.
    """
    cdir = candidate_dir or (PROCESSED_DATA_DIR / "candidate_datasets")
    frames: list[pd.DataFrame] = []
    source_input_counts: dict[str, int] = {}

    for src in APPROVED_TRAINING_SOURCES:
        path = cdir / f"{src}.parquet"
        if not path.exists():
            raise FileNotFoundError(f"Approved source Parquet missing: {path}")
        df = pd.read_parquet(path)
        source_input_counts[src] = int(len(df))
        frames.append(df)

    combined = pd.concat(frames, ignore_index=True)
    raw_combined_rows = int(len(combined))

    # Hard check: zero label conflicts among combined approved sources
    dup_mask = combined.duplicated(subset=["url_fingerprint"], keep=False)
    if dup_mask.any():
        fp_lbl = combined.loc[dup_mask, ["url_fingerprint", "standard_label"]].drop_duplicates()
        conflict_count = int((fp_lbl["url_fingerprint"].value_counts() > 1).sum())
        if conflict_count > 0:
            raise ValueError(
                f"Found {conflict_count} unresolved label conflicts in approved corpus; "
                "re-run scripts/prepare_datasets.py to quarantine conflicts first."
            )

    # Collapse cross-source canonical duplicates while preserving multi-source lineage
    deduped = combined.drop_duplicates(subset=["url_fingerprint"], keep="first").copy()
    cross_dups_collapsed = raw_combined_rows - int(len(deduped))

    if dup_mask.any():
        dup_sub = combined.loc[dup_mask, ["url_fingerprint", "dataset_id", "original_record_id"]]
        ds_map: dict[str, set[str]] = defaultdict(set)
        occ_map: dict[str, int] = defaultdict(int)
        for fp, ds_val in zip(
            dup_sub["url_fingerprint"].tolist(),
            dup_sub["dataset_id"].astype(str).tolist(),
            strict=False,
        ):
            ds_map[fp].add(ds_val)
            occ_map[fp] += 1

        upd_mask = deduped["url_fingerprint"].isin(ds_map)
        upd_fps = deduped.loc[upd_mask, "url_fingerprint"].tolist()
        deduped.loc[upd_mask, "contributing_datasets"] = [
            "|".join(sorted(ds_map[fp])) for fp in upd_fps
        ]
        deduped.loc[upd_mask, "duplicate_occurrence_count"] = (
            deduped.loc[upd_mask, "duplicate_occurrence_count"].astype("int64")
            + np.array([occ_map[fp] - 1 for fp in upd_fps], dtype="int64")
        )

    # Exclude records without valid URL or PSL registrable domain
    valid_dom = deduped["registrable_domain"].fillna("").astype(str) != ""
    valid_url = deduped["is_valid_url"].fillna(False).astype(bool)
    eligible = deduped[valid_dom & valid_url].reset_index(drop=True)
    excluded_ungroupable = int(len(deduped) - len(eligible))

    eligible["standard_label"] = eligible["standard_label"].astype("int32")

    accounting = {
        "corpus_version": CORPUS_VERSION,
        "approved_sources": list(APPROVED_TRAINING_SOURCES),
        "source_input_rows": source_input_counts,
        "raw_combined_rows": raw_combined_rows,
        "cross_source_label_conflicts": 0,
        "cross_source_canonical_duplicates_collapsed": cross_dups_collapsed,
        "unique_canonical_urls_before_validity_filter": int(len(deduped)),
        "excluded_invalid_or_ungroupable_rows": excluded_ungroupable,
        "eligible_rows": int(len(eligible)),
        "eligible_legitimate_0": int((eligible["standard_label"] == 0).sum()),
        "eligible_phishing_1": int((eligible["standard_label"] == 1).sum()),
        "eligible_unique_registrable_domains": int(eligible["registrable_domain"].nunique()),
    }
    return eligible, accounting


def load_external_unseen_benchmark(
    approved_domains: set[str],
    approved_fingerprints: set[str],
    candidate_dir: Path | None = None,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load the independent URL-Phish V2 external benchmark filtered strictly to unseen domains & URLs."""
    cdir = candidate_dir or (PROCESSED_DATA_DIR / "candidate_datasets")
    ext_path = cdir / f"{EXTERNAL_EVAL_SOURCE}.parquet"
    ext = pd.read_parquet(ext_path)
    valid = ext[
        (ext["registrable_domain"].fillna("").astype(str) != "")
        & (ext["is_valid_url"].fillna(False).astype(bool))
    ].copy()
    unseen = valid[
        (~valid["registrable_domain"].isin(approved_domains))
        & (~valid["url_fingerprint"].isin(approved_fingerprints))
    ].reset_index(drop=True)
    unseen["standard_label"] = unseen["standard_label"].astype("int32")

    summary = {
        "dataset_id": EXTERNAL_EVAL_SOURCE,
        "total_valid_rows": int(len(valid)),
        "filtered_overlapping_domain_or_url_rows": int(len(valid) - len(unseen)),
        "unseen_rows": int(len(unseen)),
        "unseen_legitimate_0": int((unseen["standard_label"] == 0).sum()),
        "unseen_phishing_1": int((unseen["standard_label"] == 1).sum()),
        "unseen_registrable_domains": int(unseen["registrable_domain"].nunique()),
    }
    return unseen, summary


def _assign_size_bucket(n_rows: int) -> str:
    if n_rows == 1:
        return "size_01_single"
    if n_rows <= 5:
        return "size_02_to_05"
    if n_rows <= 25:
        return "size_06_to_25"
    if n_rows <= 100:
        return "size_26_to_100"
    return "size_101_plus"


def assign_domain_stratified_splits(
    df: pd.DataFrame,
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    seed: int = 42,
) -> pd.Series:
    """Assign each registrable domain deterministically to train/val/test preserving row, class, and domain-size balance."""
    if not math.isclose(train_ratio + val_ratio + test_ratio, 1.0, abs_tol=1e-6):
        raise ValueError("train_ratio + val_ratio + test_ratio must equal 1.0")

    work = df[["registrable_domain", "standard_label"]].copy()
    work["_is_phish"] = (work["standard_label"] == 1).astype("int32")
    work["_is_legit"] = (work["standard_label"] == 0).astype("int32")

    grp = (
        work.groupby("registrable_domain", observed=True)
        .agg(
            n_rows=("_is_phish", "size"),
            n_phish=("_is_phish", "sum"),
            n_legit=("_is_legit", "sum"),
        )
        .reset_index()
    )

    grp["size_bucket"] = grp["n_rows"].map(_assign_size_bucket)
    grp["class_profile"] = np.where(
        (grp["n_phish"] > 0) & (grp["n_legit"] > 0),
        "mixed",
        np.where(grp["n_phish"] > 0, "pure_phish", "pure_legit"),
    )
    grp["stratum"] = grp["size_bucket"] + "__" + grp["class_profile"]

    rng = np.random.default_rng(seed)
    grp["_rand"] = rng.random(len(grp))

    ratios = {"train": train_ratio, "val": val_ratio, "test": test_ratio}
    dom_to_split: dict[str, str] = {}

    # Allocate independently within each (size_bucket, class_profile) stratum so
    # train/val/test match on row count, domain count, domain-size distribution, and class balance.
    for _stratum, sub in grp.groupby("stratum", observed=True):
        sub_sorted = sub.sort_values(by=["n_rows", "_rand"], ascending=[False, True])
        tot_rows = float(sub_sorted["n_rows"].sum())
        tot_doms = float(len(sub_sorted))
        tot_phish = float(sub_sorted["n_phish"].sum())
        tot_legit = float(sub_sorted["n_legit"].sum())

        cur = {s: [0.0, 0.0, 0.0, 0.0] for s in ratios}  # [rows, doms, legit, phish]
        for row in sub_sorted.itertuples(index=False):
            best_split = "train"
            best_delta = float("inf")
            for sname, ratio in ratios.items():
                t_r = max(ratio * tot_rows, 1.0)
                t_d = max(ratio * tot_doms, 1.0)
                t_l = max(ratio * tot_legit, 1.0)
                t_p = max(ratio * tot_phish, 1.0)
                c_r, c_d, c_l, c_p = cur[sname]

                before = (
                    ((c_r - t_r) / t_r) ** 2
                    + ((c_d - t_d) / t_d) ** 2
                    + (0.5 * ((c_l - t_l) / t_l) ** 2 if tot_legit > 0 else 0.0)
                    + (0.5 * ((c_p - t_p) / t_p) ** 2 if tot_phish > 0 else 0.0)
                )
                after = (
                    ((c_r + row.n_rows - t_r) / t_r) ** 2
                    + ((c_d + 1.0 - t_d) / t_d) ** 2
                    + (0.5 * ((c_l + row.n_legit - t_l) / t_l) ** 2 if tot_legit > 0 else 0.0)
                    + (0.5 * ((c_p + row.n_phish - t_p) / t_p) ** 2 if tot_phish > 0 else 0.0)
                )
                delta = after - before
                if delta < best_delta:
                    best_delta = delta
                    best_split = sname

            dom_to_split[row.registrable_domain] = best_split
            cur[best_split][0] += row.n_rows
            cur[best_split][1] += 1.0
            cur[best_split][2] += row.n_legit
            cur[best_split][3] += row.n_phish

    return df["registrable_domain"].map(dom_to_split).astype("string")


def verify_split_integrity(df: pd.DataFrame) -> dict[str, Any]:
    """Run hard leakage and validity checks on a split-assigned corpus."""
    valid_labels = set(df["split"].dropna().unique())
    if valid_labels != {"train", "val", "test"} or df["split"].isna().any():
        raise ValueError(f"Invalid split assignments detected: {valid_labels}")

    train_df = df[df["split"] == "train"]
    val_df = df[df["split"] == "val"]
    test_df = df[df["split"] == "test"]

    leakage = validate_grouped_split_leakage(train_df, val_df, test_df)
    if not leakage["valid"]:
        raise RuntimeError(f"SPLIT LEAKAGE DETECTED: {leakage}")

    # Verify zero same-URL label conflicts
    fp_lbl_dups = df.duplicated(subset=["url_fingerprint"], keep=False)
    if fp_lbl_dups.any():
        raise RuntimeError("Canonical URL duplicate detected inside split manifest.")

    return {
        "zero_domain_overlap_verified": True,
        "zero_canonical_url_overlap_verified": True,
        "zero_unresolved_label_conflicts_verified": True,
        "domain_overlaps": leakage["domain_overlaps"],
        "canonical_url_overlaps": leakage["canonical_url_overlaps"],
    }


def _summarize_partition(sub: pd.DataFrame, total_rows: int, total_domains: int) -> dict[str, Any]:
    n = int(len(sub))
    n_legit = int((sub["standard_label"] == 0).sum())
    n_phish = int((sub["standard_label"] == 1).sum())
    n_doms = int(sub["registrable_domain"].nunique())
    return {
        "rows": n,
        "row_share_pct": round((n / total_rows) * 100.0, 4) if total_rows else 0.0,
        "registrable_domains": n_doms,
        "domain_share_pct": round((n_doms / total_domains) * 100.0, 4) if total_domains else 0.0,
        "legitimate_0": n_legit,
        "phishing_1": n_phish,
        "legitimate_pct": round((n_legit / n) * 100.0, 4) if n else 0.0,
        "phishing_pct": round((n_phish / n) * 100.0, 4) if n else 0.0,
    }


def create_or_load_locked_splits(
    seed: int = 42,
    overwrite: bool = False,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Create and lock immutable 70/15/15 domain-grouped splits, or load existing locked splits."""
    if SPLIT_MANIFEST_PARQUET.exists() and SPLIT_SUMMARY_JSON.exists() and not overwrite:
        manifest_df = pd.read_parquet(SPLIT_MANIFEST_PARQUET)
        summary = json.loads(SPLIT_SUMMARY_JSON.read_text(encoding="utf-8"))
        # Re-verify hash & integrity on every load
        actual_sha = compute_file_sha256(SPLIT_MANIFEST_PARQUET)
        if summary.get("split_manifest_sha256") != actual_sha:
            raise RuntimeError(
                "Locked split manifest SHA-256 mismatch! Refusing to train on modified splits."
            )
        verify_split_integrity(manifest_df)
        return manifest_df, summary

    SPLIT_MANIFEST_DIR.mkdir(parents=True, exist_ok=True)
    corpus_df, accounting = build_approved_corpus()
    created_at = datetime.now(UTC).isoformat()

    corpus_df["split"] = assign_domain_stratified_splits(
        corpus_df, train_ratio=0.70, val_ratio=0.15, test_ratio=0.15, seed=seed
    )
    leakage_proof = verify_split_integrity(corpus_df)

    # Assemble immutable split manifest columns (Section 5.2)
    manifest_cols = [
        "url_fingerprint",
        "original_record_id",
        "dataset_id",
        "contributing_datasets",
        "source_version",
        "registrable_domain",
        "original_url",
        "normalized_url",
        "original_label",
        "standard_label",
        "split",
    ]
    manifest_df = corpus_df[manifest_cols].copy()
    manifest_df["corpus_version"] = CORPUS_VERSION
    manifest_df["feature_schema_version"] = FEATURE_SCHEMA_VERSION
    manifest_df["split_seed"] = int(seed)
    manifest_df["created_at_utc"] = created_at

    manifest_df.to_parquet(SPLIT_MANIFEST_PARQUET, index=False, compression="snappy")
    manifest_sha = compute_file_sha256(SPLIT_MANIFEST_PARQUET)

    total_rows = int(len(manifest_df))
    total_domains = int(manifest_df["registrable_domain"].nunique())

    # Class distribution by partition and by contributing primary source
    by_split = {
        sname: _summarize_partition(manifest_df[manifest_df["split"] == sname], total_rows, total_domains)
        for sname in ("train", "val", "test")
    }
    by_source: dict[str, Any] = {}
    for src, grp in manifest_df.groupby("dataset_id", observed=True):
        by_source[str(src)] = {
            "overall": _summarize_partition(grp, total_rows, total_domains),
            "by_split": {
                sname: _summarize_partition(
                    grp[grp["split"] == sname], len(grp), int(grp["registrable_domain"].nunique())
                )
                for sname in ("train", "val", "test")
            },
        }

    summary = {
        "schema_version": "1.0",
        "corpus_version": CORPUS_VERSION,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "split_id": f"{CORPUS_VERSION}_domain_grouped_seed{seed}",
        "split_seed": int(seed),
        "target_ratios": {"train": 0.70, "val": 0.15, "test": 0.15},
        "grouping_unit": "registrable_domain (offline tldextract 5.4.0, include_psl_private_domains=False)",
        "stratification_strategy": "domain-size-bucket x class-profile stratified group allocation",
        "created_at_utc": created_at,
        "split_manifest_path": SPLIT_MANIFEST_PARQUET.relative_to(PROJECT_ROOT).as_posix(),
        "split_manifest_sha256": manifest_sha,
        "corpus_accounting": accounting,
        "leakage_verification": leakage_proof,
        "overall_distribution": _summarize_partition(manifest_df, total_rows, total_domains),
        "split_distributions": by_split,
        "source_distributions": by_source,
    }
    SPLIT_SUMMARY_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return manifest_df, summary


def sample_domain_grouped_training_subset(
    train_df: pd.DataFrame,
    target_rows: int = 40_000,
    seed: int = 42,
) -> tuple[np.ndarray, dict[str, Any]]:
    """Select a deterministic, domain-grouped, class-stratified training subset (used for KNN).

    Samples complete ``registrable_domain`` groups without splitting any domain,
    preserving approximate training class balance and recording exact provenance.
    """
    if len(train_df) <= target_rows:
        idx = np.arange(len(train_df))
        return idx, {
            "subset_used": False,
            "rows_selected": int(len(train_df)),
            "domains_selected": int(train_df["registrable_domain"].nunique()),
        }

    work = train_df[["registrable_domain", "standard_label"]].reset_index(drop=True)
    work["_is_phish"] = (work["standard_label"] == 1).astype("int32")
    work["_is_legit"] = (work["standard_label"] == 0).astype("int32")
    grp = (
        work.groupby("registrable_domain", observed=True)
        .agg(
            n_rows=("_is_phish", "size"),
            n_phish=("_is_phish", "sum"),
            n_legit=("_is_legit", "sum"),
        )
        .reset_index()
    )
    overall_phish_rate = float(work["_is_phish"].mean())
    target_phish = int(round(target_rows * overall_phish_rate))
    target_legit = target_rows - target_phish

    rng = np.random.default_rng(seed)
    # Shuffle domains deterministically inside pure_legit, pure_phish, and mixed pools
    selected_domains: set[str] = set()
    cur_phish = 0
    cur_legit = 0

    for mask, quota_type in (
        (grp["n_phish"] > 0, "phish"),
        ((grp["n_legit"] > 0) & (grp["n_phish"] == 0), "legit"),
    ):
        sub = grp[mask].copy()
        # Cap giant single domains from dominating a 40k subset while preserving group integrity
        sub = sub[sub["n_rows"] <= 200]
        order = rng.permutation(len(sub))
        for pos in order:
            row = sub.iloc[pos]
            dom = row["registrable_domain"]
            if dom in selected_domains:
                continue
            if quota_type == "phish" and cur_phish >= target_phish:
                break
            if quota_type == "legit" and cur_legit >= target_legit:
                break
            selected_domains.add(dom)
            cur_phish += int(row["n_phish"])
            cur_legit += int(row["n_legit"])

    mask_rows = work["registrable_domain"].isin(selected_domains).to_numpy()
    indices = np.flatnonzero(mask_rows)
    sub_y = work["standard_label"].to_numpy()[indices]
    meta = {
        "subset_used": True,
        "target_rows": int(target_rows),
        "actual_rows_selected": int(len(indices)),
        "full_training_rows": int(len(train_df)),
        "subset_share_of_train_pct": round((len(indices) / len(train_df)) * 100.0, 2),
        "domains_selected": int(len(selected_domains)),
        "legitimate_0": int((sub_y == 0).sum()),
        "phishing_1": int((sub_y == 1).sum()),
        "phishing_rate_pct": round(float(np.mean(sub_y == 1)) * 100.0, 3),
        "random_seed": int(seed),
        "grouping_policy": "complete registrable_domain groups (max 200 rows/domain) preserving class balance",
    }
    return indices, meta
