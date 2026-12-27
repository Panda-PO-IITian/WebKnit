"""Unit tests for duplicate detection, conflict quarantine, and domain overlap."""

from __future__ import annotations

import pandas as pd
import pytest

from ml.data.duplicate_detection import (
    audit_within_dataset_duplicates,
    compute_cross_dataset_overlap,
    deduplicate_preserving_lineage,
    detect_label_conflicts,
)
from ml.data.url_normalization import normalize_url


def _make_standard_frame(rows: list[tuple[str, str, int | None]]) -> pd.DataFrame:
    records = []
    for idx, (ds_id, raw_url, std_label) in enumerate(rows):
        parsed = normalize_url(raw_url)
        records.append(
            {
                "dataset_id": ds_id,
                "source_file": f"{ds_id}.csv",
                "original_record_id": f"{ds_id}:{idx}",
                "original_url": parsed.original_url,
                "normalized_url": parsed.normalized_url,
                "url_fingerprint": parsed.url_fingerprint,
                "hostname": parsed.hostname,
                "registrable_domain": parsed.registrable_domain,
                "original_label": str(std_label),
                "standard_label": std_label,
            }
        )
    df = pd.DataFrame(records)
    df["standard_label"] = pd.Series(df["standard_label"], dtype="Int64")
    return df


@pytest.mark.unit
def test_distinguishes_exact_canonical_and_domain_overlap() -> None:
    df = _make_standard_frame(
        [
            ("ds_a", "https://example.com/a", 0),
            ("ds_a", "https://example.com/a", 0),  # exact + canonical dup
            ("ds_a", "HTTPS://EXAMPLE.COM:443/a", 0),  # canonical dup only (not exact)
            ("ds_a", "https://example.com/b", 0),  # same registrable domain, different URL
        ]
    )
    report = audit_within_dataset_duplicates(df)
    assert report["total_rows"] == 4
    assert report["unique_exact_urls"] == 3
    assert report["exact_duplicate_rows"] == 1
    assert report["unique_canonical_urls"] == 2
    assert report["canonical_duplicate_rows"] == 2
    assert report["unique_registrable_domains"] == 1
    assert report["domains_with_multiple_canonical_urls"] == 1
    assert report["within_dataset_conflict_urls"] == 0


@pytest.mark.unit
def test_conflicting_labels_are_quarantined_and_lineage_preserved() -> None:
    df = _make_standard_frame(
        [
            ("ds_a", "https://shared-conflict.com/login", 0),
            ("ds_b", "HTTPS://SHARED-CONFLICT.COM/login", 1),
            ("ds_a", "https://agreed-legit.org/docs", 0),
            ("ds_b", "https://agreed-legit.org/docs", 0),
            ("ds_a", "https://missing-label.net/", None),
        ]
    )

    quarantine_df, summary = detect_label_conflicts(df)
    assert summary["total_conflicting_canonical_urls"] == 1
    assert summary["cross_source_conflict_urls"] == 1
    assert len(quarantine_df) == 2

    deduped, stats = deduplicate_preserving_lineage(df)
    assert stats["removed_unmapped_label_rows"] == 1
    assert stats["quarantined_conflict_rows"] == 2
    assert stats["collapsed_same_label_duplicate_rows"] == 1
    assert stats["output_unique_canonical_rows"] == 1
    assert deduped["duplicate_occurrence_count"].iloc[0] == 2
    assert deduped["contributing_datasets"].iloc[0] == "ds_a|ds_b"


@pytest.mark.unit
def test_cross_dataset_overlap_matrix() -> None:
    df_a = _make_standard_frame(
        [
            ("ds_a", "https://common.example.com/page", 0),
            ("ds_a", "https://only-a.example.org/", 0),
            ("ds_a", "https://conflict.example.net/x", 0),
        ]
    )
    df_b = _make_standard_frame(
        [
            ("ds_b", "HTTPS://COMMON.EXAMPLE.COM/page", 0),
            ("ds_b", "https://other.example.com/phish", 1),
            ("ds_b", "https://conflict.example.net/x", 1),
        ]
    )
    ov = compute_cross_dataset_overlap({"ds_a": df_a, "ds_b": df_b})
    ab = ov["pairwise"]["ds_a"]["ds_b"]
    assert ab["exact_url_overlap"] == 1  # conflict.example.net/x exact match
    assert ab["canonical_url_overlap"] == 2  # common + conflict
    assert ab["same_label_canonical_overlap"] == 1
    assert ab["conflicting_label_canonical_overlap"] == 1
    assert ab["registrable_domain_overlap"] == 2  # example.com and example.net
