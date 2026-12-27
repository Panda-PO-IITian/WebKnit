"""Tests for statistical bias diagnostics and source-lineage analysis modules."""

from __future__ import annotations

import pandas as pd
import pytest

from ml.data.dataset_statistics import (
    compute_cramers_v,
    compute_dataset_url_and_bias_audit,
    compute_normalized_mutual_info,
)
from ml.data.duplicate_detection import compute_cross_dataset_overlap
from ml.data.source_lineage import build_source_lineage_manifest
from ml.data.url_normalization import parse_url_record


@pytest.mark.ml
def test_cramers_v_and_nmi_detect_perfect_vs_independent_signals() -> None:
    y = pd.Series([0, 0, 0, 0, 1, 1, 1, 1])
    perfect = pd.Series([True, True, True, True, False, False, False, False])
    independent = pd.Series([True, False, True, False, True, False, True, False])

    assert compute_cramers_v(perfect, y) == 1.0
    assert compute_normalized_mutual_info(perfect, y) == 1.0
    assert compute_cramers_v(independent, y) == 0.0
    assert compute_normalized_mutual_info(independent, y) == 0.0


@pytest.mark.ml
def test_bias_audit_flags_severe_https_and_root_path_skew() -> None:
    urls = [
        ("https://legit-one.org", 0),
        ("https://legit-two.edu", 0),
        ("https://legit-three.gov", 0),
        ("https://legit-four.org", 0),
        ("http://phish-one.xyz/login/verify?id=1", 1),
        ("http://phish-two.top/account/update?id=2", 1),
        ("http://phish-three.xyz/signin/auth?id=3", 1),
        ("http://phish-four.top/wallet/confirm?id=4", 1),
    ]
    rows = []
    for idx, (u, lbl) in enumerate(urls):
        rec = parse_url_record(u)
        rec["dataset_id"] = "synthetic_bias_check"
        rec["source_file"] = "synthetic.csv"
        rec["original_record_id"] = f"syn:{idx}"
        rec["original_label"] = str(lbl)
        rec["standard_label"] = lbl
        rows.append(rec)

    df = pd.DataFrame(rows)
    df["standard_label"] = pd.Series(df["standard_label"], dtype="Int64")
    audit = compute_dataset_url_and_bias_audit(df)

    bias = audit["bias_diagnostics"]
    assert bias["both_classes_present"] is True
    assert bias["https_rate_gap_legit_minus_phish_pp"] == 100.0
    assert bias["root_only_rate_gap_legit_minus_phish_pp"] == 100.0
    assert bias["has_query_rate_gap_phish_minus_legit_pp"] == 100.0
    assert any("SEVERE_HTTPS_SHORTCUT_SKEW" in f for f in bias["bias_warning_flags"])
    assert any("SEVERE_ROOT_PATH_SKEW" in f for f in bias["bias_warning_flags"])


@pytest.mark.ml
def test_source_lineage_detects_empirical_subset_relationship() -> None:
    parent_urls = [f"https://site{i}.org/page" for i in range(10)]
    child_urls = parent_urls[:5]

    def _build(ds: str, ulist: list[str]) -> pd.DataFrame:
        recs = []
        for idx, u in enumerate(ulist):
            rec = parse_url_record(u)
            rec.update(
                {
                    "dataset_id": ds,
                    "source_file": f"{ds}.csv",
                    "original_record_id": f"{ds}:{idx}",
                    "original_label": "0",
                    "standard_label": 0,
                }
            )
            recs.append(rec)
        frame = pd.DataFrame(recs)
        frame["standard_label"] = pd.Series(frame["standard_label"], dtype="Int64")
        return frame

    ov = compute_cross_dataset_overlap(
        {"parent_ds": _build("parent_ds", parent_urls), "child_ds": _build("child_ds", child_urls)}
    )
    lineage = build_source_lineage_manifest(ov, overlap_threshold_pct=5.0)
    edges = lineage["empirically_detected_overlap_edges"]
    assert len(edges) == 1
    assert edges[0]["canonical_url_overlap"] == 5
    assert "subset" in edges[0]["inferred_relationship"]
