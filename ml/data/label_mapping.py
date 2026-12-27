"""Explicit, verified target-label mapping into WebKnit's common binary convention.

WebKnit common internal label convention:
    * ``0`` = legitimate / benign
    * ``1`` = phishing

Important governance rules:
    * Never infer label meanings solely from a column name.
    * Always preserve the original raw label in ``original_label``.
    * Any missing, unexpected, or ambiguous label value maps to ``None``
      (unmapped) so it is audited explicitly rather than silently coerced.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import pandas as pd

STANDARD_LEGITIMATE = 0
STANDARD_PHISHING = 1


@dataclass(frozen=True)
class LabelMappingSpec:
    """Verified label mapping specification for a single dataset file."""

    dataset_id: str
    source_file: str
    label_column: str | None
    mapping: dict[str, int]
    fixed_label: int | None
    documentation_basis: str
    verified_against_file: bool
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# Every specification below has been verified against both official repository
# documentation/README files and the actual downloaded files in data/raw/.
LABEL_MAP_SPEC: dict[str, LabelMappingSpec] = {
    "uci_967_phiusiil": LabelMappingSpec(
        dataset_id="uci_967_phiusiil",
        source_file="data/raw/uci_967_phiusiil/extracted/PhiUSIIL_Phishing_URL_Dataset.csv",
        label_column="label",
        mapping={"1": STANDARD_LEGITIMATE, "0": STANDARD_PHISHING},
        fixed_label=None,
        documentation_basis=(
            "UCI ML Repository Dataset 967 official page (134,850 legitimate = 1; "
            "100,945 phishing = 0) verified against PhiUSIIL_Phishing_URL_Dataset.csv "
            "value counts {1: 134850, 0: 100945}."
        ),
        verified_against_file=True,
        notes="Inverted relative to WebKnit convention (raw 1 -> std 0, raw 0 -> std 1).",
    ),
    "mendeley_legitphish": LabelMappingSpec(
        dataset_id="mendeley_legitphish",
        source_file="data/raw/mendeley_legitphish/url_features_extracted1.csv",
        label_column="ClassLabel",
        mapping={"1": STANDARD_LEGITIMATE, "0": STANDARD_PHISHING},
        fixed_label=None,
        documentation_basis=(
            "Mendeley DOI 10.17632/hx4m73v2sf.2 official description ('ClassLabel: 1 = Legitimate, "
            "0 = Phishing'; 63,678 phishing, 37,540 legitimate) verified against "
            "url_features_extracted1.csv value counts {0.0: 63678, 1.0: 37540, NaN: 1}."
        ),
        verified_against_file=True,
        notes=(
            "Inverted relative to WebKnit convention. Explains published 101,219 vs 101,218 "
            "discrepancy: row index 65118 has ClassLabel = NaN and remains explicitly unmapped."
        ),
    ),
    "mendeley_url_phish_v2": LabelMappingSpec(
        dataset_id="mendeley_url_phish_v2",
        source_file="data/raw/mendeley_url_phish_v2/Dataset.csv",
        label_column="label",
        mapping={"0": STANDARD_LEGITIMATE, "1": STANDARD_PHISHING},
        fixed_label=None,
        documentation_basis=(
            "Mendeley DOI 10.17632/65z9twcx3r.2 official description ('0 = benign, 1 = phishing'; "
            "100,000 benign, 16,600 phishing) verified against Dataset.csv {0: 100000, 1: 16600}."
        ),
        verified_against_file=True,
        notes="Matches WebKnit convention directly (raw 0 -> std 0, raw 1 -> std 1).",
    ),
    "mendeley_philegit_100k": LabelMappingSpec(
        dataset_id="mendeley_philegit_100k",
        source_file="data/raw/mendeley_philegit_100k/extracted/PhiLegit-100K.csv",
        label_column="label_legit_1_phish_0",
        mapping={"1": STANDARD_LEGITIMATE, "0": STANDARD_PHISHING},
        fixed_label=None,
        documentation_basis=(
            "Extracted README_PhiLegit-100K.md ('label_legit_1_phish_0 (1 = legitimate, "
            "0 = phishing)') verified against PhiLegit-100K.csv {0: 50000, 1: 50000} and "
            "source_dataset cross-tabulation."
        ),
        verified_against_file=True,
        notes="Inverted relative to WebKnit convention; derived from PhiUSIIL and LegitPhish.",
    ),
    "mendeley_phishing_2024_combined": LabelMappingSpec(
        dataset_id="mendeley_phishing_2024_combined",
        source_file="data/raw/mendeley_phishing_2024/URL dataset.csv",
        label_column="type",
        mapping={"legitimate": STANDARD_LEGITIMATE, "phishing": STANDARD_PHISHING},
        fixed_label=None,
        documentation_basis=(
            "Mendeley DOI 10.17632/vfszbj9b36.1 official description ('legitimate' = 345,738; "
            "'phishing' = 104,438) verified against 'URL dataset.csv' "
            "{'legitimate': 345738, 'phishing': 104438}."
        ),
        verified_against_file=True,
        notes="String target labels mapped case-insensitively with original string preserved.",
    ),
    "mendeley_phishing_2024_phishing_only": LabelMappingSpec(
        dataset_id="mendeley_phishing_2024_phishing_only",
        source_file="data/raw/mendeley_phishing_2024/Phishing URLs.csv",
        label_column="Type",
        mapping={"Phishing": STANDARD_PHISHING},
        fixed_label=STANDARD_PHISHING,
        documentation_basis=(
            "Mendeley DOI 10.17632/vfszbj9b36.1 official description ('exclusively contains "
            "54,807 URLs identified as phishing') verified against 'Phishing URLs.csv' "
            "{'Phishing': 54807}."
        ),
        verified_against_file=True,
        notes="Phishing-only companion file under the same DOI as 'URL dataset.csv'.",
    ),
    "mendeley_phishing_2026": LabelMappingSpec(
        dataset_id="mendeley_phishing_2026",
        source_file="data/raw/mendeley_phishing_2026/dataset2.csv",
        label_column="Label",
        mapping={"0": STANDARD_LEGITIMATE, "1": STANDARD_PHISHING},
        fixed_label=None,
        documentation_basis=(
            "Mendeley DOI 10.17632/3jddhy2f6s.1 official description (94,919 legitimate, "
            "54,807 phishing) verified against dataset2.csv {0: 94919, 1: 54807} and "
            "manual inspection of inert URL strings per class."
        ),
        verified_against_file=True,
        notes="Matches WebKnit convention directly (raw 0 -> std 0, raw 1 -> std 1).",
    ),
    "uci_327_historical": LabelMappingSpec(
        dataset_id="uci_327_historical",
        source_file="data/raw/uci_327_historical/extracted/Training Dataset.arff",
        label_column="Result",
        mapping={"1": STANDARD_LEGITIMATE, "-1": STANDARD_PHISHING},
        fixed_label=None,
        documentation_basis=(
            "UCI ML Repository Dataset 327 + extracted 'Phishing Websites Features.docx' "
            "rule encoding (+1 = Legitimate, -1 = Phishing) verified against "
            "'Training Dataset.arff' {1: 6157, -1: 4898} and SSLfinal_State/URL_of_Anchor means."
        ),
        verified_against_file=True,
        notes="Historical EDA dataset only (no raw URL column); never merged into URL-only corpus.",
    ),
}


def _normalize_raw_key(val: Any) -> str | None:
    """Normalize a raw target cell into a lookup key without fabricating values."""
    if val is None or pd.isna(val):
        return None
    if isinstance(val, bool):
        return "1" if val else "0"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        if val.is_integer():
            return str(int(val))
        return str(val)
    text = str(val).strip()
    if text == "":
        return None
    if text.endswith(".0"):
        prefix = text[:-2]
        if prefix.lstrip("-").isdigit():
            return prefix
    return text.lower()


def standardize_label_value(raw_value: Any, spec: LabelMappingSpec) -> int | None:
    """Map a single raw label value using ``spec``, returning None if unmapped/invalid."""
    key = _normalize_raw_key(raw_value)
    if key is None:
        return None
    lowered_map = {k.lower(): v for k, v in spec.mapping.items()}
    return lowered_map.get(key)


def map_labels(
    df: pd.DataFrame,
    spec: LabelMappingSpec,
) -> tuple[pd.Series, pd.Series, dict[str, Any]]:
    """Map a dataset's raw target column into ``(original_label_series, standard_label_series, stats)``.

    Standardized labels use pandas nullable integer dtype ``Int64`` so unmapped
    or missing values remain explicit ``<NA>`` rather than being coerced.
    """
    if spec.label_column and spec.label_column in df.columns:
        raw_series = df[spec.label_column]
        original_series = raw_series.astype("string")
        mapped_vals = [standardize_label_value(v, spec) for v in raw_series.tolist()]
        std_series = pd.Series(mapped_vals, index=df.index, dtype="Int64")
    elif spec.fixed_label is not None and spec.label_column is None:
        original_series = pd.Series(
            ["<implicit_phishing_only>" if spec.fixed_label == 1 else "<implicit_legitimate_only>"]
            * len(df),
            index=df.index,
            dtype="string",
        )
        std_series = pd.Series([spec.fixed_label] * len(df), index=df.index, dtype="Int64")
    else:
        raise KeyError(
            f"Configured label column '{spec.label_column}' not found for dataset '{spec.dataset_id}'. "
            f"Available columns: {list(df.columns)}"
        )

    unmapped_mask = std_series.isna()
    unmapped_examples = (
        original_series[unmapped_mask].value_counts(dropna=False).head(10).to_dict()
        if unmapped_mask.any()
        else {}
    )
    stats = {
        "dataset_id": spec.dataset_id,
        "label_column": spec.label_column,
        "total_rows": int(len(df)),
        "mapped_legitimate_0": int((std_series == STANDARD_LEGITIMATE).sum()),
        "mapped_phishing_1": int((std_series == STANDARD_PHISHING).sum()),
        "unmapped_or_missing_rows": int(unmapped_mask.sum()),
        "unmapped_value_counts": {str(k): int(v) for k, v in unmapped_examples.items()},
    }
    return original_series, std_series, stats
