"""Strict feature-schema validation and pre-training feature quality analysis."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd

from ml.data.dataset_statistics import compute_cramers_v
from ml.features.feature_schema import (
    FEATURE_BY_NAME,
    FEATURE_DTYPES,
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
)


class FeatureValidationError(ValueError):
    """Raised when a feature matrix violates the WebKnit feature schema contract."""


def validate_feature_dataframe(df: pd.DataFrame, raise_on_error: bool = True) -> dict[str, Any]:
    """Validate column presence, order, numeric dtypes, finiteness, and domain bounds."""
    errors: list[str] = []
    actual_cols = list(df.columns)
    expected_cols = list(FEATURE_NAMES)

    missing = [c for c in expected_cols if c not in actual_cols]
    unexpected = [c for c in actual_cols if c not in expected_cols]
    if missing:
        errors.append(f"Missing expected features: {missing}")
    if unexpected:
        errors.append(f"Unexpected extra features: {unexpected}")
    if not missing and not unexpected and actual_cols != expected_cols:
        errors.append("Feature column order does not match FEATURE_NAMES canonical order.")

    dtype_mismatches: dict[str, dict[str, str]] = {}
    nan_counts: dict[str, int] = {}
    inf_counts: dict[str, int] = {}
    range_violations: dict[str, int] = {}

    for col in expected_cols:
        if col not in df.columns:
            continue
        series = df[col]
        if not pd.api.types.is_numeric_dtype(series):
            errors.append(f"Feature '{col}' has non-numeric dtype '{series.dtype}'.")
            dtype_mismatches[col] = {"expected": FEATURE_DTYPES[col], "actual": str(series.dtype)}
            continue

        arr = series.to_numpy(dtype=np.float64, copy=False)
        n_nan = int(np.isnan(arr).sum())
        n_inf = int(np.isinf(arr).sum())
        if n_nan > 0:
            nan_counts[col] = n_nan
            errors.append(f"Feature '{col}' contains {n_nan} NaN values.")
        if n_inf > 0:
            inf_counts[col] = n_inf
            errors.append(f"Feature '{col}' contains {n_inf} infinite values.")

        spec = FEATURE_BY_NAME[col]
        finite_vals = arr[np.isfinite(arr)]
        if finite_vals.size > 0:
            bad = 0
            if spec.min_value is not None:
                bad += int((finite_vals < spec.min_value - 1e-6).sum())
            if spec.max_value is not None:
                bad += int((finite_vals > spec.max_value + 1e-6).sum())
            if spec.is_binary:
                bad += int((~np.isin(finite_vals, [0.0, 1.0])).sum())
            if bad > 0:
                range_violations[col] = bad
                errors.append(
                    f"Feature '{col}' has {bad} values outside allowed bounds "
                    f"[{spec.min_value}, {spec.max_value}] (binary={spec.is_binary})."
                )

    result = {
        "valid": len(errors) == 0,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "row_count": int(len(df)),
        "feature_count": len(actual_cols),
        "missing_features": missing,
        "unexpected_features": unexpected,
        "order_matches": actual_cols == expected_cols,
        "dtype_mismatches": dtype_mismatches,
        "nan_counts": nan_counts,
        "inf_counts": inf_counts,
        "range_violations": range_violations,
        "errors": errors,
    }
    if raise_on_error and errors:
        raise FeatureValidationError("; ".join(errors))
    return result


def _eta_squared(values: np.ndarray, groups: pd.Series) -> float:
    """Compute correlation ratio (eta-squared) of a numeric feature across categorical groups."""
    grand_mean = float(np.mean(values))
    ss_total = float(np.sum((values - grand_mean) ** 2))
    if ss_total <= 1e-12:
        return 0.0
    tmp = pd.DataFrame({"v": values, "g": groups.astype(str).to_numpy()})
    agg = tmp.groupby("g", observed=True)["v"].agg(["count", "mean"])
    ss_between = float(np.sum(agg["count"] * (agg["mean"] - grand_mean) ** 2))
    return round(max(0.0, min(1.0, ss_between / ss_total)), 4)


def run_feature_quality_audit(
    x_df: pd.DataFrame,
    y: pd.Series | np.ndarray,
    dataset_ids: pd.Series,
    diagnostic_is_https: np.ndarray | None = None,
    corr_threshold: float = 0.85,
) -> dict[str, Any]:
    """Perform Section 4 pre-training feature quality, correlation, outlier, and bias audit.

    Should be computed on the training partition (or audited corpus prior to tuning)
    without modifying any features automatically.
    """
    validation = validate_feature_dataframe(x_df, raise_on_error=True)
    y_arr = np.asarray(y, dtype=np.int32)
    dataset_ids_clean = pd.Series(np.asarray(dataset_ids, dtype=object))
    legit_mask = y_arr == 0
    phish_mask = y_arr == 1

    per_feature: list[dict[str, Any]] = []
    constant_features: list[str] = []
    near_constant_features: list[str] = []

    for col in FEATURE_NAMES:
        spec = FEATURE_BY_NAME[col]
        vals = x_df[col].to_numpy(dtype=np.float64)
        n = len(vals)
        nunique = int(x_df[col].nunique(dropna=False))
        top_share = float(x_df[col].value_counts().iloc[0] / n) if n > 0 else 0.0
        std_val = float(np.std(vals))
        mean_val = float(np.mean(vals))

        q = np.quantile(vals, [0.01, 0.25, 0.50, 0.75, 0.95, 0.99]) if n > 0 else np.zeros(6)
        iqr = float(q[3] - q[1])
        if iqr > 0:
            outlier_rate = float(np.mean((vals < q[1] - 1.5 * iqr) | (vals > q[3] + 1.5 * iqr)))
        else:
            outlier_rate = 0.0

        # Point-biserial correlation with target (Pearson against binary 0/1)
        if std_val > 1e-12 and np.std(y_arr) > 1e-12:
            target_corr = float(np.corrcoef(vals, y_arr)[0, 1])
        else:
            target_corr = 0.0

        # Source association: Cramér's V for binary features, eta-squared for numeric features
        source_eta2 = _eta_squared(vals, dataset_ids_clean)
        source_cramers_v = (
            compute_cramers_v(pd.Series(vals), dataset_ids_clean) if spec.is_binary else None
        )

        if nunique <= 1:
            constant_features.append(col)
        elif top_share >= 0.995 or std_val < 1e-4:
            near_constant_features.append(col)

        legit_vals = vals[legit_mask]
        phish_vals = vals[phish_mask]
        per_feature.append(
            {
                "feature": col,
                "group": spec.group,
                "dtype": spec.dtype,
                "is_binary": spec.is_binary,
                "missing_count": 0,
                "nunique": nunique,
                "top_value_share": round(top_share, 5),
                "mean": round(mean_val, 4),
                "std": round(std_val, 4),
                "min": round(float(np.min(vals)), 4),
                "p25": round(float(q[1]), 4),
                "median": round(float(q[2]), 4),
                "p75": round(float(q[3]), 4),
                "p95": round(float(q[4]), 4),
                "p99": round(float(q[5]), 4),
                "max": round(float(np.max(vals)), 4),
                "iqr_outlier_rate_pct": round(outlier_rate * 100.0, 3),
                "legit_mean": round(float(np.mean(legit_vals)), 4) if legit_vals.size else None,
                "phish_mean": round(float(np.mean(phish_vals)), 4) if phish_vals.size else None,
                "legit_median": round(float(np.median(legit_vals)), 4) if legit_vals.size else None,
                "phish_median": round(float(np.median(phish_vals)), 4) if phish_vals.size else None,
                "target_pearson_r": round(target_corr, 4),
                "source_eta_squared": source_eta2,
                "source_cramers_v": source_cramers_v,
            }
        )

    # Pairwise Pearson & Spearman correlations across all 36 numeric features
    # Compute Spearman on a deterministic 100k sample if dataset is huge for laptop speed
    pearson_mat = x_df.corr(method="pearson")
    if len(x_df) > 100_000:
        spearman_mat = x_df.sample(n=100_000, random_state=42).corr(method="spearman")
    else:
        spearman_mat = x_df.corr(method="spearman")

    high_corr_pairs: list[dict[str, Any]] = []
    duplicate_feature_pairs: list[dict[str, Any]] = []
    cols = list(FEATURE_NAMES)
    for i in range(len(cols)):
        for j in range(i + 1, len(cols)):
            pr = float(pearson_mat.iloc[i, j])
            sr = float(spearman_mat.iloc[i, j])
            if np.isnan(pr):
                continue
            if abs(pr) >= 0.9999:
                duplicate_feature_pairs.append(
                    {"feature_a": cols[i], "feature_b": cols[j], "pearson_r": round(pr, 5)}
                )
            if abs(pr) >= corr_threshold or abs(sr) >= corr_threshold:
                high_corr_pairs.append(
                    {
                        "feature_a": cols[i],
                        "feature_b": cols[j],
                        "pearson_r": round(pr, 4),
                        "spearman_rho": round(sr, 4),
                    }
                )
    high_corr_pairs.sort(key=lambda d: -max(abs(d["pearson_r"]), abs(d["spearman_rho"])))

    # Audit excluded diagnostic candidate_is_https quantitatively
    excluded_https_audit: dict[str, Any] | None = None
    if diagnostic_is_https is not None:
        https_series = pd.Series(diagnostic_is_https)
        y_series = pd.Series(y_arr)
        excluded_https_audit = {
            "candidate_feature": "candidate_is_https",
            "status": "EXCLUDED_FROM_MODEL_INPUTS",
            "cramers_v_with_target": compute_cramers_v(https_series, y_series),
            "cramers_v_with_dataset_source": compute_cramers_v(https_series, dataset_ids_clean),
            "legit_https_rate_pct": round(float(np.mean(diagnostic_is_https[legit_mask])) * 100.0, 3),
            "phish_https_rate_pct": round(float(np.mean(diagnostic_is_https[phish_mask])) * 100.0, 3),
            "justification": (
                "Strong dataset-origin shortcut that reverses polarity on external URL-Phish V2 "
                "(35.1% legit HTTPS vs 91.4% phish HTTPS). Excluded to enforce generalizable lexical learning."
            ),
        }

    return {
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "rows_audited": int(len(x_df)),
        "feature_count": len(FEATURE_NAMES),
        "schema_validation": validation,
        "constant_features": constant_features,
        "near_constant_features": near_constant_features,
        "duplicate_feature_pairs": duplicate_feature_pairs,
        "high_correlation_pairs_threshold": corr_threshold,
        "high_correlation_pairs": high_corr_pairs,
        "excluded_candidate_is_https_audit": excluded_https_audit,
        "per_feature_summary": per_feature,
    }
