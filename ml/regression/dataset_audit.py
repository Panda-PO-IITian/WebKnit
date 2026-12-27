"""Dataset auditing, leakage enforcement, and group-aware splitting for supplementary regression research.

Dataset: UCI RT-IoT2022 (UCI ML Repository ID 942, CC BY 4.0).
Target : ``log10_flow_duration_ms = log10(flow_duration * 1000.0)`` on deduplicated
         multi-millisecond IoT and cyberattack network flows (``flow_duration >= 0.001 s``).
Leakage prevention:
    ALL temporal, inter-arrival time (IAT), rate, active/idle duration, raw port
    identifier, row-index, and attack-class label columns are strictly excluded
    from input features and verified programmatically before training.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from ml.data.data_validation import compute_file_sha256
from ml.data.loading import PROJECT_ROOT

REGRESSION_DATA_DIR = PROJECT_ROOT / "research" / "regression_lab" / "data" / "uci_942_rt_iot2022"
RT_IOT2022_CSV_PATH = REGRESSION_DATA_DIR / "RT_IOT2022"
RT_IOT2022_ZIP_PATH = REGRESSION_DATA_DIR / "rt-iot2022.zip"
EXPECTED_ZIP_SHA256 = "bcaa24d62abbb1215be576d5cf9c02dfcb0bb7c4c2f5a00e03055afaa1ed109e"

REGRESSION_TARGET_RAW = "flow_duration"
REGRESSION_TARGET_NAME = "log10_flow_duration_ms"
MIN_FLOW_DURATION_SEC = 0.001  # 1 ms threshold to exclude identical 4-us Hping flood point mass

# Strictly NON-TEMPORAL structural flow predictors (zero timing/rate/IAT/active/idle/label columns)
ALLOWED_NUMERIC_FEATURES: tuple[str, ...] = (
    "fwd_pkts_tot",
    "bwd_pkts_tot",
    "fwd_data_pkts_tot",
    "bwd_data_pkts_tot",
    "down_up_ratio",
    "fwd_header_size_tot",
    "fwd_header_size_min",
    "fwd_header_size_max",
    "bwd_header_size_tot",
    "bwd_header_size_min",
    "bwd_header_size_max",
    "flow_FIN_flag_count",
    "flow_SYN_flag_count",
    "flow_RST_flag_count",
    "fwd_PSH_flag_count",
    "bwd_PSH_flag_count",
    "flow_ACK_flag_count",
    "fwd_pkts_payload.min",
    "fwd_pkts_payload.max",
    "fwd_pkts_payload.tot",
    "fwd_pkts_payload.avg",
    "fwd_pkts_payload.std",
    "bwd_pkts_payload.min",
    "bwd_pkts_payload.max",
    "bwd_pkts_payload.tot",
    "bwd_pkts_payload.avg",
    "bwd_pkts_payload.std",
    "fwd_init_window_size",
    "bwd_init_window_size",
    "fwd_last_window_size",
)

ALLOWED_CATEGORICAL_FEATURES: tuple[str, ...] = ("proto", "service")

# Explicit blacklist of temporal, rate, active/idle, label, and identifier columns
EXCLUDED_LEAKAGE_AND_METADATA_COLS: frozenset[str] = frozenset(
    {
        "Unnamed: 0",
        "id.orig_p",
        "id.resp_p",
        "flow_duration",
        "fwd_pkts_per_sec",
        "bwd_pkts_per_sec",
        "flow_pkts_per_sec",
        "payload_bytes_per_second",
        "fwd_iat.min",
        "fwd_iat.max",
        "fwd_iat.tot",
        "fwd_iat.avg",
        "fwd_iat.std",
        "bwd_iat.min",
        "bwd_iat.max",
        "bwd_iat.tot",
        "bwd_iat.avg",
        "bwd_iat.std",
        "flow_iat.min",
        "flow_iat.max",
        "flow_iat.tot",
        "flow_iat.avg",
        "flow_iat.std",
        "fwd_bulk_rate",
        "bwd_bulk_rate",
        "active.min",
        "active.max",
        "active.tot",
        "active.avg",
        "active.std",
        "idle.min",
        "idle.max",
        "idle.tot",
        "idle.avg",
        "idle.std",
        "Attack_type",
        "log10_flow_duration_ms",
    }
)


def assert_no_target_leakage(feature_cols: list[str] | tuple[str, ...]) -> None:
    """Raise ``ValueError`` if any temporal, rate, target, or label column enters features."""
    bad = sorted(set(feature_cols) & EXCLUDED_LEAKAGE_AND_METADATA_COLS)
    temporal_substr = [
        c
        for c in feature_cols
        if any(tok in c.lower() for tok in ("duration", "iat", "per_sec", "per_second", "rate", "active", "idle", "attack"))
    ]
    violations = sorted(set(bad) | set(temporal_substr))
    if violations:
        raise ValueError(f"Target/temporal leakage violation detected in regression features: {violations}")


def audit_and_prepare_rt_iot2022(
    csv_path: Path = RT_IOT2022_CSV_PATH,
    zip_path: Path = RT_IOT2022_ZIP_PATH,
    min_duration_sec: float = MIN_FLOW_DURATION_SEC,
    seed: int = 42,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Audit raw UCI RT-IoT2022, verify integrity, remove exact duplicates, and assign group splits.

    Grouping key:
        ``id.orig_p`` (source ephemeral port) is used as the group key in a
        70 / 15 / 15 group-aware split so repeated flows sharing a source port
        never span across train, validation, and test partitions.
    """
    if not csv_path.exists():
        raise FileNotFoundError(f"UCI RT-IoT2022 extracted file missing at {csv_path}")

    zip_sha = compute_file_sha256(zip_path) if zip_path.exists() else None
    csv_sha = compute_file_sha256(csv_path)

    raw_df = pd.read_csv(csv_path)
    n_raw = int(len(raw_df))
    n_nulls = int(raw_df.isna().sum().sum())

    # Drop row-index artifact & exact duplicate flow records
    if "Unnamed: 0" in raw_df.columns:
        dedup_df = raw_df.drop(columns=["Unnamed: 0"]).drop_duplicates().reset_index(drop=True)
    else:
        dedup_df = raw_df.drop_duplicates().reset_index(drop=True)
    n_dedup = int(len(dedup_df))
    n_exact_dups_removed = n_raw - n_dedup

    # Filter to genuinely multi-millisecond continuous flows (>= 1 ms) to avoid degenerate
    # microsecond single-burst DOS_SYN_Hping point mass (~4 us) dominating linear regression
    valid_df = dedup_df[dedup_df[REGRESSION_TARGET_RAW] >= min_duration_sec].copy().reset_index(drop=True)
    n_filtered = int(len(valid_df))

    # Construct continuous log10 millisecond target: 0.0 = 1 ms, 3.0 = 1 s, 6.0 = 1000 s
    valid_df[REGRESSION_TARGET_NAME] = np.log10(
        valid_df[REGRESSION_TARGET_RAW].to_numpy(dtype=np.float64) * 1000.0
    )

    all_features = list(ALLOWED_NUMERIC_FEATURES) + list(ALLOWED_CATEGORICAL_FEATURES)
    assert_no_target_leakage(all_features)
    missing_cols = [c for c in all_features if c not in valid_df.columns]
    if missing_cols:
        raise ValueError(f"Missing expected RT-IoT2022 feature columns: {missing_cols}")

    # Group-aware 70 / 15 / 15 split by source port (id.orig_p)
    groups = valid_df["id.orig_p"].to_numpy()
    gss_outer = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=seed)
    train_idx, hold_idx = next(gss_outer.split(valid_df, valid_df[REGRESSION_TARGET_NAME], groups=groups))

    hold_groups = groups[hold_idx]
    gss_inner = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=seed + 1)
    val_rel, test_rel = next(gss_inner.split(hold_idx, groups=hold_groups))
    val_idx = hold_idx[val_rel]
    test_idx = hold_idx[test_rel]

    split_col = np.full(len(valid_df), "", dtype=object)
    split_col[train_idx] = "train"
    split_col[val_idx] = "val"
    split_col[test_idx] = "test"
    valid_df["split"] = split_col

    # Verify zero group overlap across splits
    g_tr = set(valid_df.loc[valid_df["split"] == "train", "id.orig_p"])
    g_va = set(valid_df.loc[valid_df["split"] == "val", "id.orig_p"])
    g_te = set(valid_df.loc[valid_df["split"] == "test", "id.orig_p"])
    overlaps = {
        "train_val": len(g_tr & g_va),
        "train_test": len(g_tr & g_te),
        "val_test": len(g_va & g_te),
    }
    if any(v > 0 for v in overlaps.values()):
        raise RuntimeError(f"Regression group split leakage detected: {overlaps}")

    y_vals = valid_df[REGRESSION_TARGET_NAME].to_numpy(dtype=np.float64)
    raw_dur = valid_df[REGRESSION_TARGET_RAW].to_numpy(dtype=np.float64)
    audit = {
        "dataset_id": "uci_942_rt_iot2022",
        "official_source": "https://archive.ics.uci.edu/dataset/942/rt-iot2022",
        "license": "CC BY 4.0",
        "citation": "B. S. Sharmila & R. Nagapadma, Cybersecurity (2023)",
        "zip_sha256": zip_sha,
        "zip_sha256_verified": zip_sha == EXPECTED_ZIP_SHA256 if zip_sha is not None else False,
        "csv_sha256": csv_sha,
        "raw_rows": n_raw,
        "raw_columns": int(raw_df.shape[1]),
        "raw_null_values": n_nulls,
        "exact_duplicates_removed": n_exact_dups_removed,
        "deduplicated_rows": n_dedup,
        "min_flow_duration_filter_sec": min_duration_sec,
        "rows_excluded_sub_ms_or_zero": n_dedup - n_filtered,
        "eligible_continuous_rows": n_filtered,
        "target_raw_column": REGRESSION_TARGET_RAW,
        "target_model_column": REGRESSION_TARGET_NAME,
        "target_unique_values": int(valid_df[REGRESSION_TARGET_NAME].nunique()),
        "target_unique_ratio_pct": round((valid_df[REGRESSION_TARGET_NAME].nunique() / n_filtered) * 100.0, 2),
        "target_raw_seconds_summary": {
            "min": round(float(np.min(raw_dur)), 6),
            "p25": round(float(np.quantile(raw_dur, 0.25)), 6),
            "median": round(float(np.median(raw_dur)), 6),
            "p75": round(float(np.quantile(raw_dur, 0.75)), 6),
            "p95": round(float(np.quantile(raw_dur, 0.95)), 6),
            "max": round(float(np.max(raw_dur)), 4),
        },
        "target_log10_ms_summary": {
            "mean": round(float(np.mean(y_vals)), 4),
            "std": round(float(np.std(y_vals)), 4),
            "min": round(float(np.min(y_vals)), 4),
            "p25": round(float(np.quantile(y_vals, 0.25)), 4),
            "median": round(float(np.median(y_vals)), 4),
            "p75": round(float(np.quantile(y_vals, 0.75)), 4),
            "max": round(float(np.max(y_vals)), 4),
        },
        "numeric_feature_count": len(ALLOWED_NUMERIC_FEATURES),
        "categorical_feature_count": len(ALLOWED_CATEGORICAL_FEATURES),
        "allowed_numeric_features": list(ALLOWED_NUMERIC_FEATURES),
        "allowed_categorical_features": list(ALLOWED_CATEGORICAL_FEATURES),
        "excluded_leakage_columns_count": len(EXCLUDED_LEAKAGE_AND_METADATA_COLS),
        "split_strategy": f"GroupShuffleSplit(group=id.orig_p, 70/15/15, seed={seed})",
        "group_overlaps": overlaps,
        "split_counts": {
            s: {
                "rows": int((valid_df["split"] == s).sum()),
                "unique_id_orig_p": int(valid_df.loc[valid_df["split"] == s, "id.orig_p"].nunique()),
                "target_mean": round(float(valid_df.loc[valid_df["split"] == s, REGRESSION_TARGET_NAME].mean()), 4),
                "target_std": round(float(valid_df.loc[valid_df["split"] == s, REGRESSION_TARGET_NAME].std()), 4),
            }
            for s in ("train", "val", "test")
        },
        "attack_type_counts": {str(k): int(v) for k, v in valid_df["Attack_type"].value_counts().items()},
        "service_counts": {str(k): int(v) for k, v in valid_df["service"].value_counts().items()},
    }
    return valid_df, audit
