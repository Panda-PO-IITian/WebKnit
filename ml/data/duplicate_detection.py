"""Exact URL duplicate, canonical URL duplicate, label conflict, and domain overlap auditing.

Maintains a strict conceptual separation between:
    1. Exact URL duplicates (identical raw string ``original_url``).
    2. Canonical URL duplicates (identical ``normalized_url`` / ``url_fingerprint``).
    3. Label conflicts (same canonical URL assigned both ``0`` and ``1``).
    4. Registrable-domain overlap (distinct canonical URLs sharing one registrable domain).

Conflicting canonical URLs are quarantined with full source provenance rather
than silently dropped or relabeled. Same-label duplicates retain source lineage.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

import pandas as pd

REQUIRED_STANDARD_COLUMNS = (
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
)


def _validate_standard_columns(df: pd.DataFrame) -> None:
    missing = [c for c in REQUIRED_STANDARD_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f"DataFrame missing required standard columns: {missing}")


def audit_within_dataset_duplicates(df: pd.DataFrame) -> dict[str, Any]:
    """Audit exact duplicates, canonical duplicates, conflicts, and domain overlap within one source."""
    _validate_standard_columns(df)
    total_rows = int(len(df))
    if total_rows == 0:
        return {
            "total_rows": 0,
            "unique_exact_urls": 0,
            "exact_duplicate_rows": 0,
            "unique_canonical_urls": 0,
            "canonical_duplicate_rows": 0,
            "within_dataset_conflict_urls": 0,
            "within_dataset_conflict_rows": 0,
            "unique_registrable_domains": 0,
            "domains_with_multiple_canonical_urls": 0,
            "domains_in_both_classes": 0,
        }

    unique_exact = int(df["original_url"].nunique(dropna=True))
    exact_dups = total_rows - unique_exact

    unique_canon = int(df["url_fingerprint"].nunique(dropna=True))
    canon_dups = total_rows - unique_canon

    labeled = df[df["standard_label"].isin([0, 1])]
    dup_fp_mask = labeled.duplicated(subset=["url_fingerprint"], keep=False)
    if dup_fp_mask.any():
        dup_labeled = labeled.loc[dup_fp_mask, ["url_fingerprint", "standard_label"]].drop_duplicates()
        fp_counts = dup_labeled["url_fingerprint"].value_counts()
        conflict_fps = set(fp_counts[fp_counts > 1].index)
        conflict_rows = int(labeled["url_fingerprint"].isin(conflict_fps).sum())
    else:
        conflict_fps = set()
        conflict_rows = 0

    valid_domains = labeled[labeled["registrable_domain"].astype(str) != ""]
    unique_domains = int(valid_domains["registrable_domain"].nunique())
    dom_url_pairs = valid_domains[["registrable_domain", "url_fingerprint"]].drop_duplicates()
    multi_url_domains = int((dom_url_pairs["registrable_domain"].value_counts() > 1).sum())
    dom_cls_pairs = valid_domains[["registrable_domain", "standard_label"]].drop_duplicates()
    both_class_domains = int((dom_cls_pairs["registrable_domain"].value_counts() > 1).sum())

    return {
        "total_rows": total_rows,
        "unique_exact_urls": unique_exact,
        "exact_duplicate_rows": exact_dups,
        "exact_duplicate_rate_pct": round((exact_dups / total_rows) * 100.0, 4),
        "unique_canonical_urls": unique_canon,
        "canonical_duplicate_rows": canon_dups,
        "canonical_duplicate_rate_pct": round((canon_dups / total_rows) * 100.0, 4),
        "within_dataset_conflict_urls": len(conflict_fps),
        "within_dataset_conflict_rows": conflict_rows,
        "unique_registrable_domains": unique_domains,
        "domains_with_multiple_canonical_urls": multi_url_domains,
        "domains_in_both_classes": both_class_domains,
    }


def detect_label_conflicts(combined_df: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Identify all canonical URLs with contradictory standardized labels (both 0 and 1).

    Returns
    -------
    tuple[pd.DataFrame, dict[str, Any]]
        ``(quarantine_records_df, conflict_summary_dict)``
        ``quarantine_records_df`` retains every raw row participating in any
        label conflict with full source lineage.
    """
    _validate_standard_columns(combined_df)
    labeled = combined_df[combined_df["standard_label"].isin([0, 1])].copy()
    if labeled.empty:
        return labeled.iloc[0:0], {
            "total_conflicting_canonical_urls": 0,
            "total_conflicting_rows": 0,
            "within_source_conflict_urls": 0,
            "cross_source_conflict_urls": 0,
            "conflicts_by_source_pair": {},
            "sample_conflicts": [],
        }

    dup_fp_mask = labeled.duplicated(subset=["url_fingerprint"], keep=False)
    if dup_fp_mask.any():
        fp_lbl_pairs = labeled.loc[dup_fp_mask, ["url_fingerprint", "standard_label"]].drop_duplicates()
        fp_counts = fp_lbl_pairs["url_fingerprint"].value_counts()
        conflict_fps = set(fp_counts[fp_counts > 1].index)
    else:
        conflict_fps = set()
    if not conflict_fps:
        return labeled.iloc[0:0], {
            "total_conflicting_canonical_urls": 0,
            "total_conflicting_rows": 0,
            "within_source_conflict_urls": 0,
            "cross_source_conflict_urls": 0,
            "conflicts_by_source_pair": {},
            "sample_conflicts": [],
        }

    quarantine_df = labeled[labeled["url_fingerprint"].isin(conflict_fps)].copy()
    quarantine_df["quarantine_reason"] = "contradictory_labels_same_canonical_url"

    within_source = 0
    cross_source = 0
    pair_counts: dict[str, int] = defaultdict(int)
    samples: list[dict[str, Any]] = []

    for fp, grp in quarantine_df.groupby("url_fingerprint", observed=True):
        sources_0 = sorted(set(grp.loc[grp["standard_label"] == 0, "dataset_id"].astype(str)))
        sources_1 = sorted(set(grp.loc[grp["standard_label"] == 1, "dataset_id"].astype(str)))
        all_sources = sorted(set(sources_0) | set(sources_1))
        if len(all_sources) == 1:
            within_source += 1
        else:
            cross_source += 1
        for s0 in sources_0:
            for s1 in sources_1:
                pair_key = f"{s0}(legit=0) vs {s1}(phish=1)"
                pair_counts[pair_key] += 1
        if len(samples) < 25:
            samples.append(
                {
                    "url_fingerprint": str(fp),
                    "normalized_url": str(grp["normalized_url"].iloc[0]),
                    "registrable_domain": str(grp["registrable_domain"].iloc[0]),
                    "legit_sources": sources_0,
                    "phish_sources": sources_1,
                    "row_count": int(len(grp)),
                }
            )

    summary = {
        "total_conflicting_canonical_urls": len(conflict_fps),
        "total_conflicting_rows": int(len(quarantine_df)),
        "within_source_conflict_urls": within_source,
        "cross_source_conflict_urls": cross_source,
        "conflicts_by_source_pair": dict(sorted(pair_counts.items(), key=lambda kv: -kv[1])),
        "sample_conflicts": samples,
    }
    return quarantine_df, summary


def deduplicate_preserving_lineage(
    df: pd.DataFrame,
    quarantine_fps: set[str] | None = None,
) -> tuple[pd.DataFrame, dict[str, int]]:
    """Deduplicate same-label canonical URLs while preserving all contributing provenance.

    Conflicting canonical URLs (if present in ``quarantine_fps`` or within ``df``)
    are excluded from the returned clean table and counted explicitly.
    """
    _validate_standard_columns(df)
    total_input = int(len(df))
    work = df.copy()

    # Track unmapped/missing labels separately
    valid_label_mask = work["standard_label"].isin([0, 1])
    unmapped_rows = int((~valid_label_mask).sum())
    work = work[valid_label_mask]

    # Track empty/invalid URLs separately
    valid_url_mask = work["normalized_url"].astype(str).str.strip() != ""
    empty_url_rows = int((~valid_url_mask).sum())
    work = work[valid_url_mask]

    # Detect within-df conflicts only among duplicated fingerprints (vectorized C fast path)
    dup_fp_mask = work.duplicated(subset=["url_fingerprint"], keep=False)
    if dup_fp_mask.any():
        fp_lbl_pairs = work.loc[dup_fp_mask, ["url_fingerprint", "standard_label"]].drop_duplicates()
        fp_counts = fp_lbl_pairs["url_fingerprint"].value_counts()
        internal_conflicts = set(fp_counts[fp_counts > 1].index)
    else:
        internal_conflicts = set()
    all_quarantined = internal_conflicts | (quarantine_fps or set())

    quarantined_mask = work["url_fingerprint"].isin(all_quarantined)
    quarantined_rows = int(quarantined_mask.sum())
    clean = work[~quarantined_mask]

    if clean.empty:
        return clean, {
            "input_rows": total_input,
            "removed_unmapped_label_rows": unmapped_rows,
            "removed_empty_url_rows": empty_url_rows,
            "quarantined_conflict_rows": quarantined_rows,
            "collapsed_same_label_duplicate_rows": 0,
            "output_unique_canonical_rows": 0,
        }

    # Fast vectorized lineage aggregation: only aggregate over fingerprints that actually repeat.
    clean_dup_mask = clean.duplicated(subset=["url_fingerprint"], keep=False)
    deduped = clean.drop_duplicates(subset=["url_fingerprint"], keep="first").copy()
    deduped["duplicate_occurrence_count"] = 1
    deduped["contributing_datasets"] = deduped["dataset_id"].astype(str)
    deduped["sample_original_record_ids"] = deduped["original_record_id"].astype(str)

    if clean_dup_mask.any():
        dup_subset = clean.loc[
            clean_dup_mask, ["url_fingerprint", "dataset_id", "original_record_id"]
        ]
        occ_map = dup_subset["url_fingerprint"].value_counts().to_dict()
        ds_map: dict[str, set[str]] = defaultdict(set)
        rec_map: dict[str, list[str]] = defaultdict(list)
        for fp, ds_val, rec_val in zip(
            dup_subset["url_fingerprint"].tolist(),
            dup_subset["dataset_id"].astype(str).tolist(),
            dup_subset["original_record_id"].astype(str).tolist(),
            strict=False,
        ):
            ds_map[fp].add(ds_val)
            if len(rec_map[fp]) < 5:
                rec_map[fp].append(rec_val)

        upd_mask = deduped["url_fingerprint"].isin(occ_map)
        upd_fps = deduped.loc[upd_mask, "url_fingerprint"].tolist()
        deduped.loc[upd_mask, "duplicate_occurrence_count"] = [occ_map[fp] for fp in upd_fps]
        deduped.loc[upd_mask, "contributing_datasets"] = [
            "|".join(sorted(ds_map[fp])) for fp in upd_fps
        ]
        deduped.loc[upd_mask, "sample_original_record_ids"] = [
            "|".join(rec_map[fp]) for fp in upd_fps
        ]

    deduped["duplicate_occurrence_count"] = deduped["duplicate_occurrence_count"].astype("int64")

    collapsed = int(len(clean) - len(deduped))
    stats = {
        "input_rows": total_input,
        "removed_unmapped_label_rows": unmapped_rows,
        "removed_empty_url_rows": empty_url_rows,
        "quarantined_conflict_rows": quarantined_rows,
        "collapsed_same_label_duplicate_rows": collapsed,
        "output_unique_canonical_rows": int(len(deduped)),
    }
    return deduped, stats


def compute_cross_dataset_overlap(
    dataset_frames: dict[str, pd.DataFrame],
) -> dict[str, Any]:
    """Compute pairwise exact URL, canonical URL, and registrable-domain overlap matrices."""
    names = list(dataset_frames.keys())
    exact_sets: dict[str, set[str]] = {}
    canon_sets: dict[str, set[str]] = {}
    domain_sets: dict[str, set[str]] = {}
    canon_label_maps: dict[str, dict[str, set[int]]] = {}

    for name, df in dataset_frames.items():
        _validate_standard_columns(df)
        exact_sets[name] = set(df["original_url"].dropna().astype(str))
        canon_sets[name] = set(df["url_fingerprint"].dropna().astype(str))
        domain_sets[name] = set(
            d for d in df["registrable_domain"].dropna().astype(str) if d != ""
        )
        labeled = df[df["standard_label"].isin([0, 1])]
        lmap: dict[str, set[int]] = defaultdict(set)
        for fp, lbl in zip(labeled["url_fingerprint"], labeled["standard_label"], strict=False):
            lmap[str(fp)].add(int(lbl))
        canon_label_maps[name] = lmap

    pairwise: dict[str, dict[str, Any]] = {}
    for i, a in enumerate(names):
        pairwise[a] = {}
        for j, b in enumerate(names):
            if i == j:
                pairwise[a][b] = {
                    "exact_url_overlap": len(exact_sets[a]),
                    "canonical_url_overlap": len(canon_sets[a]),
                    "registrable_domain_overlap": len(domain_sets[a]),
                    "canonical_pct_of_row_dataset": 100.0,
                    "domain_pct_of_row_dataset": 100.0,
                    "same_label_canonical_overlap": len(canon_sets[a]),
                    "conflicting_label_canonical_overlap": 0,
                }
                continue

            exact_ov = len(exact_sets[a] & exact_sets[b])
            shared_canon = canon_sets[a] & canon_sets[b]
            canon_ov = len(shared_canon)
            dom_ov = len(domain_sets[a] & domain_sets[b])

            same_lbl = 0
            conflict_lbl = 0
            map_a = canon_label_maps[a]
            map_b = canon_label_maps[b]
            for fp in shared_canon:
                la = map_a.get(fp, set())
                lb = map_b.get(fp, set())
                if la and lb:
                    if la == lb and len(la) == 1:
                        same_lbl += 1
                    else:
                        conflict_lbl += 1

            pairwise[a][b] = {
                "exact_url_overlap": exact_ov,
                "canonical_url_overlap": canon_ov,
                "registrable_domain_overlap": dom_ov,
                "canonical_pct_of_row_dataset": round(
                    (canon_ov / len(canon_sets[a])) * 100.0, 4
                )
                if canon_sets[a]
                else 0.0,
                "domain_pct_of_row_dataset": round(
                    (dom_ov / len(domain_sets[a])) * 100.0, 4
                )
                if domain_sets[a]
                else 0.0,
                "same_label_canonical_overlap": same_lbl,
                "conflicting_label_canonical_overlap": conflict_lbl,
            }

    return {
        "datasets": names,
        "dataset_unique_counts": {
            name: {
                "unique_exact_urls": len(exact_sets[name]),
                "unique_canonical_urls": len(canon_sets[name]),
                "unique_registrable_domains": len(domain_sets[name]),
            }
            for name in names
        },
        "pairwise": pairwise,
    }
