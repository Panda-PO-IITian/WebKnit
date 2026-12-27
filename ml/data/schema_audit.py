"""Schema, missing-value, duplicate, and target-column auditing utilities."""

from __future__ import annotations

import re
from typing import Any

import pandas as pd

from ml.data.loading import LoadedDatasetInfo

_URL_COL_PATTERNS = re.compile(r"^(url|urls|raw_url|original_url|link|website|uri)$", re.IGNORECASE)
_TIMESTAMP_COL_PATTERNS = re.compile(
    r"(date|time|timestamp|created|collected|submission|verified|updated|year|month)",
    re.IGNORECASE,
)


def detect_url_column(columns: list[str]) -> str | None:
    """Detect a likely raw URL column by exact/normalized name."""
    for col in columns:
        if _URL_COL_PATTERNS.match(col.strip()):
            return col
    return None


def detect_timestamp_columns(columns: list[str]) -> list[str]:
    """Return columns whose names suggest dates or timestamps."""
    return [col for col in columns if _TIMESTAMP_COL_PATTERNS.search(col)]


def count_exact_full_row_duplicates(df: pd.DataFrame) -> int:
    """Count exact duplicate rows across all columns efficiently."""
    if df.empty:
        return 0
    # Fast path using 64-bit row hashes to locate candidate duplicate buckets,
    # then verify exact duplicates only on collided rows to guarantee zero false positives.
    row_hashes = pd.util.hash_pandas_object(df, index=False)
    dup_hash_mask = row_hashes.duplicated(keep=False)
    if not dup_hash_mask.any():
        return 0
    candidates = df.loc[dup_hash_mask]
    return int(candidates.duplicated(keep="first").sum())


def audit_dataframe_schema(
    df: pd.DataFrame,
    load_info: LoadedDatasetInfo,
    target_col: str | None = None,
    url_col: str | None = None,
) -> dict[str, Any]:
    """Produce a complete schema, missingness, duplicate, and target audit dictionary."""
    row_count = int(len(df))
    col_names = list(df.columns)
    dtypes = {col: str(dtype) for col, dtype in df.dtypes.items()}

    missing_per_col: dict[str, int] = {}
    empty_string_per_col: dict[str, int] = {}
    for col in col_names:
        series = df[col]
        na_count = int(series.isna().sum())
        if na_count > 0:
            missing_per_col[col] = na_count
        if pd.api.types.is_string_dtype(series) or series.dtype == object:
            non_null = series.dropna().astype(str)
            empty_cnt = int((non_null.str.strip() == "").sum())
            if empty_cnt > 0:
                empty_string_per_col[col] = empty_cnt

    detected_url_col = url_col if (url_col and url_col in df.columns) else detect_url_column(col_names)
    timestamp_cols = detect_timestamp_columns(col_names)
    exact_row_dups = count_exact_full_row_duplicates(df)

    target_info: dict[str, Any] = {
        "target_column": target_col,
        "distinct_values": [],
        "value_counts": {},
        "value_percentages": {},
        "missing_target_count": 0,
    }
    if target_col and target_col in df.columns:
        tseries = df[target_col]
        missing_target = int(tseries.isna().sum())
        vc = tseries.dropna().astype(str).str.strip().value_counts(dropna=False)
        counts_dict = {str(k): int(v) for k, v in vc.items()}
        pct_dict = {
            str(k): round((int(v) / row_count) * 100.0, 4) if row_count > 0 else 0.0
            for k, v in vc.items()
        }
        target_info = {
            "target_column": target_col,
            "distinct_values": list(counts_dict.keys()),
            "value_counts": counts_dict,
            "value_percentages": pct_dict,
            "missing_target_count": missing_target,
        }

    return {
        "file_path": str(load_info.path.name),
        "file_format": load_info.file_format,
        "encoding": load_info.encoding,
        "row_count": row_count,
        "column_count": len(col_names),
        "columns": col_names,
        "dtypes": dtypes,
        "missing_values_by_column": missing_per_col,
        "total_missing_cells": int(sum(missing_per_col.values())),
        "empty_strings_by_column": empty_string_per_col,
        "total_empty_string_cells": int(sum(empty_string_per_col.values())),
        "malformed_line_count": int(load_info.malformed_line_count),
        "exact_full_row_duplicates": exact_row_dups,
        "has_raw_url_column": detected_url_col is not None,
        "raw_url_column": detected_url_col,
        "timestamp_columns_detected": timestamp_cols,
        "target": target_info,
    }
