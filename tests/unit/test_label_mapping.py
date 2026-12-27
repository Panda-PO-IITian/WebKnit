"""Unit tests for verified dataset label mappings."""

from __future__ import annotations

import pandas as pd
import pytest

from ml.data.label_mapping import (
    LABEL_MAP_SPEC,
    STANDARD_LEGITIMATE,
    STANDARD_PHISHING,
    map_labels,
    standardize_label_value,
)


@pytest.mark.unit
def test_all_registered_label_specs_are_verified() -> None:
    expected_ids = {
        "uci_967_phiusiil",
        "mendeley_legitphish",
        "mendeley_url_phish_v2",
        "mendeley_philegit_100k",
        "mendeley_phishing_2024_combined",
        "mendeley_phishing_2024_phishing_only",
        "mendeley_phishing_2026",
        "uci_327_historical",
    }
    assert expected_ids.issubset(set(LABEL_MAP_SPEC.keys()))
    for ds_id, spec in LABEL_MAP_SPEC.items():
        assert spec.verified_against_file is True, f"{ds_id} is not marked verified"


@pytest.mark.unit
def test_inverted_label_mappings_phiusiil_legitphish_philegit() -> None:
    for ds_id in ("uci_967_phiusiil", "mendeley_legitphish", "mendeley_philegit_100k"):
        spec = LABEL_MAP_SPEC[ds_id]
        assert standardize_label_value(1, spec) == STANDARD_LEGITIMATE
        assert standardize_label_value(0, spec) == STANDARD_PHISHING
        assert standardize_label_value("1.0", spec) == STANDARD_LEGITIMATE
        assert standardize_label_value("0.0", spec) == STANDARD_PHISHING


@pytest.mark.unit
def test_direct_and_string_and_ternary_mappings() -> None:
    assert standardize_label_value(0, LABEL_MAP_SPEC["mendeley_url_phish_v2"]) == 0
    assert standardize_label_value(1, LABEL_MAP_SPEC["mendeley_url_phish_v2"]) == 1

    comb_spec = LABEL_MAP_SPEC["mendeley_phishing_2024_combined"]
    assert standardize_label_value("legitimate", comb_spec) == 0
    assert standardize_label_value("PHISHING", comb_spec) == 1

    uci327_spec = LABEL_MAP_SPEC["uci_327_historical"]
    assert standardize_label_value(1, uci327_spec) == 0
    assert standardize_label_value(-1, uci327_spec) == 1


@pytest.mark.unit
def test_missing_or_unexpected_labels_remain_explicitly_unmapped() -> None:
    spec = LABEL_MAP_SPEC["mendeley_legitphish"]
    df = pd.DataFrame({"ClassLabel": [1.0, 0.0, float("nan"), "unknown_value"]})
    orig, std, stats = map_labels(df, spec)

    assert len(orig) == 4
    assert std.iloc[0] == 0
    assert std.iloc[1] == 1
    assert pd.isna(std.iloc[2])
    assert pd.isna(std.iloc[3])
    assert stats["mapped_legitimate_0"] == 1
    assert stats["mapped_phishing_1"] == 1
    assert stats["unmapped_or_missing_rows"] == 2
