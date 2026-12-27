"""Read-only dataset loading utilities for WebKnit.

All loaders treat files inside ``data/raw/`` strictly as immutable inputs.
Supports CSV files (with safe encoding fallback and optional chunked iteration)
as well as Weka ARFF files (used by UCI Dataset 327 Phishing Websites).
"""

from __future__ import annotations

import csv
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[2]
RAW_DATA_DIR = PROJECT_ROOT / "data" / "raw"
INTERIM_DATA_DIR = PROJECT_ROOT / "data" / "interim"
PROCESSED_DATA_DIR = PROJECT_ROOT / "data" / "processed"
SAMPLE_DATA_DIR = PROJECT_ROOT / "data" / "sample"
MANIFESTS_DIR = PROJECT_ROOT / "data" / "manifests"


@dataclass(frozen=True)
class DatasetFileEntry:
    """Canonical definition of an acquired raw dataset table inside data/raw/."""

    dataset_id: str
    parent_receipt_id: str
    display_name: str
    relative_path: str
    url_column: str | None
    label_column: str
    source_version: str
    source_provenance: str
    published_record_count: int
    has_raw_urls: bool
    reported_collection_sources: str
    collection_timeframe: str
    known_limitations: str


DATASET_REGISTRY: dict[str, DatasetFileEntry] = {
    "uci_967_phiusiil": DatasetFileEntry(
        dataset_id="uci_967_phiusiil",
        parent_receipt_id="uci_967_phiusiil",
        display_name="UCI PhiUSIIL Phishing URL Dataset",
        relative_path="data/raw/uci_967_phiusiil/extracted/PhiUSIIL_Phishing_URL_Dataset.csv",
        url_column="URL",
        label_column="label",
        source_version="2024-05-12",
        source_provenance="UCI ML Repository ID 967 (DOI: 10.1016/j.cose.2023.103545)",
        published_record_count=235795,
        has_raw_urls=True,
        reported_collection_sources="Phishing and legitimate URLs with corresponding webpage source code (Prasad & Chandra, 2024)",
        collection_timeframe="Published 2024 (no per-row timestamps)",
        known_limitations=(
            "Contains webpage-derived features not available to a URL-only classifier; "
            "requires verification of root-domain and HTTPS concentration bias."
        ),
    ),
    "mendeley_legitphish": DatasetFileEntry(
        dataset_id="mendeley_legitphish",
        parent_receipt_id="mendeley_legitphish",
        display_name="LegitPhish Dataset",
        relative_path="data/raw/mendeley_legitphish/url_features_extracted1.csv",
        url_column="URL",
        label_column="ClassLabel",
        source_version="2",
        source_provenance="Mendeley Data DOI: 10.17632/hx4m73v2sf.2",
        published_record_count=101219,
        has_raw_urls=True,
        reported_collection_sources="Phishing from URLHaus and scraped malicious repositories; legitimate described as Wikipedia/Stack Overflow and scraped sites",
        collection_timeframe="Published 2025-05-22 (no per-row timestamps)",
        known_limitations=(
            "Published class sum (101,218) differs from stated total (101,219) due to 1 missing ClassLabel row; "
            "large legitimate overlap with PhiUSIIL despite different stated collection narrative."
        ),
    ),
    "mendeley_url_phish_v2": DatasetFileEntry(
        dataset_id="mendeley_url_phish_v2",
        parent_receipt_id="mendeley_url_phish_v2",
        display_name="URL-Phish V2",
        relative_path="data/raw/mendeley_url_phish_v2/Dataset.csv",
        url_column="url",
        label_column="label",
        source_version="2",
        source_provenance="Mendeley Data DOI: 10.17632/65z9twcx3r.2",
        published_record_count=116600,
        has_raw_urls=True,
        reported_collection_sources="Benign from Research Organization Registry (ROR Data, Sept 2025); phishing from PhishTank (Nov 2024 – Sept 2025)",
        collection_timeframe="Nov 2024 – Sept 2025 (published 2026-03-09; no per-row timestamps)",
        known_limitations=(
            "Severe source separation: benign class is exclusively organization homepages from ROR (.edu/.gov/org roots) "
            "while phishing comes from PhishTank; high risk of learning source artifacts."
        ),
    ),
    "mendeley_philegit_100k": DatasetFileEntry(
        dataset_id="mendeley_philegit_100k",
        parent_receipt_id="mendeley_philegit_100k",
        display_name="PhiLegit-100K",
        relative_path="data/raw/mendeley_philegit_100k/extracted/PhiLegit-100K.csv",
        url_column="URL",
        label_column="label_legit_1_phish_0",
        source_version="1",
        source_provenance="Mendeley Data DOI: 10.17632/726pyz4j53.1 (derived from PhiUSIIL + LegitPhish)",
        published_record_count=100000,
        has_raw_urls=True,
        reported_collection_sources="Derived balanced sample (50k/50k) combining UCI PhiUSIIL and Mendeley LegitPhish",
        collection_timeframe="Published 2026-09-22 (derived from 2024/2025 parent corpora; no per-row timestamps)",
        known_limitations=(
            "Not independent from PhiUSIIL or LegitPhish; artificial 50/50 balancing does not reflect real-world prevalence "
            "and inherits strong parent-source structural biases."
        ),
    ),
    "mendeley_phishing_2024_combined": DatasetFileEntry(
        dataset_id="mendeley_phishing_2024_combined",
        parent_receipt_id="mendeley_phishing_2024",
        display_name="Mendeley Phishing URL Dataset (2024) — Combined File",
        relative_path="data/raw/mendeley_phishing_2024/URL dataset.csv",
        url_column="url",
        label_column="type",
        source_version="1",
        source_provenance="Mendeley Data DOI: 10.17632/vfszbj9b36.1 (URL dataset.csv)",
        published_record_count=450176,
        has_raw_urls=True,
        reported_collection_sources="PhishTank, Majestic Million, and other unspecified sources",
        collection_timeframe="Published 2024-04-02 (no per-row timestamps)",
        known_limitations=(
            "Unspecified auxiliary sources; companion file 'Phishing URLs.csv' under the same DOI must be audited for overlap."
        ),
    ),
    "mendeley_phishing_2024_phishing_only": DatasetFileEntry(
        dataset_id="mendeley_phishing_2024_phishing_only",
        parent_receipt_id="mendeley_phishing_2024",
        display_name="Mendeley Phishing URL Dataset (2024) — Phishing-Only File",
        relative_path="data/raw/mendeley_phishing_2024/Phishing URLs.csv",
        url_column="url",
        label_column="Type",
        source_version="1",
        source_provenance="Mendeley Data DOI: 10.17632/vfszbj9b36.1 (Phishing URLs.csv)",
        published_record_count=54807,
        has_raw_urls=True,
        reported_collection_sources="Phishing-only companion file (54,807 URLs) under DOI 10.17632/vfszbj9b36.1",
        collection_timeframe="Published 2024-04-02 (no per-row timestamps)",
        known_limitations=(
            "Single-class (phishing-only) companion file; must not be assumed independent from URL dataset.csv or Dataset F."
        ),
    ),
    "mendeley_phishing_2026": DatasetFileEntry(
        dataset_id="mendeley_phishing_2026",
        parent_receipt_id="mendeley_phishing_2026",
        display_name="Mendeley Phishing URL Dataset (January 2026)",
        relative_path="data/raw/mendeley_phishing_2026/dataset2.csv",
        url_column="URL",
        label_column="Label",
        source_version="1",
        source_provenance="Mendeley Data DOI: 10.17632/3jddhy2f6s.1",
        published_record_count=149726,
        has_raw_urls=True,
        reported_collection_sources="Common Crawl (CC-MAIN-2024-33) for legitimate URLs and PhishTank for phishing URLs",
        collection_timeframe="Common Crawl Aug 2024 + PhishTank (published 2026-01-09; no per-row timestamps)",
        known_limitations=(
            "Common Crawl extraction may include trailing HTML/JS quote artifacts; phishing count (54,807) "
            "matches Dataset E phishing-only file and must be checked for reuse."
        ),
    ),
    "uci_327_historical": DatasetFileEntry(
        dataset_id="uci_327_historical",
        parent_receipt_id="uci_327_historical",
        display_name="UCI Phishing Websites Dataset (Historical)",
        relative_path="data/raw/uci_327_historical/extracted/Training Dataset.arff",
        url_column=None,
        label_column="Result",
        source_version="2012 (UCI updated 2024-03-05)",
        source_provenance="UCI ML Repository ID 327 (DOI: 10.24432/C51W2X)",
        published_record_count=11055,
        has_raw_urls=False,
        reported_collection_sources="PhishTank archive, MillerSmiles archive, Google search operators (2010–2012)",
        collection_timeframe="2010–2012 (historical)",
        known_limitations=(
            "Contains only 30 precomputed ternary/binary features with NO raw URL column; "
            "reserved strictly for historical coursework EDA and never merged into URL-only corpus."
        ),
    ),
}


@dataclass(frozen=True)
class LoadedDatasetInfo:
    """Metadata captured while loading a raw dataset file."""

    path: Path
    file_format: str
    encoding: str
    malformed_line_count: int
    total_rows: int
    columns: list[str]


def detect_text_encoding(path: Path) -> str:
    """Detect whether a CSV/ARFF file can be decoded cleanly as UTF-8 or falls back to Latin-1."""
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            with path.open("r", encoding=enc) as fh:
                # Read up to 2 MiB sample to validate encoding quickly; full read still handles fallback
                fh.read(2 * 1024 * 1024)
            return enc
        except UnicodeDecodeError:
            continue
    return "latin-1"


def count_malformed_csv_rows(path: Path, encoding: str) -> tuple[int, int, list[str]]:
    """Scan a CSV file row-by-row to count data rows and column-count mismatches.

    Returns
    -------
    tuple[int, int, list[str]]
        ``(total_data_rows, malformed_row_count, header_columns)``
    """
    total_rows = 0
    malformed = 0
    header: list[str] = []

    with path.open("r", encoding=encoding, errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        try:
            header = next(reader)
        except StopIteration:
            return (0, 0, [])
        expected_cols = len(header)
        for row in reader:
            total_rows += 1
            if len(row) != expected_cols:
                malformed += 1

    return (total_rows, malformed, header)


def load_csv_dataframe(
    path: Path,
    usecols: list[str] | None = None,
    dtype: dict[str, Any] | type | None = None,
    low_memory: bool = False,
) -> tuple[pd.DataFrame, LoadedDatasetInfo]:
    """Load a raw CSV file read-only with safe encoding detection and malformed-row counting."""
    encoding = detect_text_encoding(path)
    total_raw_rows, malformed_count, raw_header = count_malformed_csv_rows(path, encoding)

    try:
        df = pd.read_csv(
            path,
            encoding=encoding,
            usecols=usecols,
            dtype=dtype,
            low_memory=low_memory,
            keep_default_na=True,
            on_bad_lines="skip",
        )
    except UnicodeDecodeError:
        encoding = "latin-1"
        total_raw_rows, malformed_count, raw_header = count_malformed_csv_rows(path, encoding)
        df = pd.read_csv(
            path,
            encoding=encoding,
            usecols=usecols,
            dtype=dtype,
            low_memory=low_memory,
            keep_default_na=True,
            on_bad_lines="skip",
        )

    info = LoadedDatasetInfo(
        path=path,
        file_format="csv",
        encoding=encoding,
        malformed_line_count=malformed_count,
        total_rows=len(df),
        columns=list(df.columns) if usecols else raw_header,
    )
    return df, info


def iter_csv_chunks(
    path: Path,
    chunksize: int = 50_000,
    usecols: list[str] | None = None,
    dtype: dict[str, Any] | type | None = None,
) -> Iterator[pd.DataFrame]:
    """Yield chunks from a raw CSV file without loading the full table into memory."""
    encoding = detect_text_encoding(path)
    reader = pd.read_csv(
        path,
        encoding=encoding,
        chunksize=chunksize,
        usecols=usecols,
        dtype=dtype,
        low_memory=False,
        keep_default_na=True,
        on_bad_lines="skip",
    )
    yield from reader


def load_arff_dataframe(path: Path) -> tuple[pd.DataFrame, LoadedDatasetInfo]:
    """Load a Weka ARFF dataset (such as UCI Dataset 327) cleanly into a DataFrame."""
    encoding = detect_text_encoding(path)
    attributes: list[str] = []
    rows: list[list[str]] = []
    malformed = 0
    in_data = False

    with path.open("r", encoding=encoding, errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("%"):
                continue
            lower = line.lower()
            if not in_data:
                if lower.startswith("@attribute"):
                    parts = line.split(None, 2)
                    if len(parts) >= 2:
                        attr_name = parts[1].strip("'\"")
                        attributes.append(attr_name)
                elif lower.startswith("@data"):
                    in_data = True
                continue

            values = [v.strip().strip("'\"") for v in line.split(",")]
            if len(values) != len(attributes):
                malformed += 1
                continue
            rows.append(values)

    df = pd.DataFrame(rows, columns=attributes)
    for col in df.columns:
        numeric = pd.to_numeric(df[col], errors="coerce")
        if numeric.notna().all():
            df[col] = numeric.astype("int64") if (numeric % 1 == 0).all() else numeric

    info = LoadedDatasetInfo(
        path=path,
        file_format="arff",
        encoding=encoding,
        malformed_line_count=malformed,
        total_rows=len(df),
        columns=attributes,
    )
    return df, info


def load_tabular_file(
    path: Path,
    usecols: list[str] | None = None,
    dtype: dict[str, Any] | type | None = None,
) -> tuple[pd.DataFrame, LoadedDatasetInfo]:
    """Dispatch read-only loader by file extension (.csv or .arff)."""
    ext = path.suffix.lower()
    if ext == ".csv":
        return load_csv_dataframe(path, usecols=usecols, dtype=dtype)
    if ext == ".arff":
        return load_arff_dataframe(path)
    raise ValueError(f"Unsupported tabular file extension: {path.name}")
