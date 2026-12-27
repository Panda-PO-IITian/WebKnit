"""Statistical summaries, collection-bias diagnostics, and grouped-split feasibility analysis.

Strictly exploratory/statistical — NO machine-learning classifiers are trained here.
All URL operations are purely local and inert.
"""

from __future__ import annotations

import math
from typing import Any

import numpy as np
import pandas as pd

from ml.data.url_normalization import extract_url_structure_metrics


def compute_url_metrics_frame(df: pd.DataFrame, url_col: str = "original_url") -> pd.DataFrame:
    """Extract inert structural URL audit metrics for every row in ``df``."""
    records = [extract_url_structure_metrics(u) for u in df[url_col].tolist()]
    metrics_df = pd.DataFrame(records, index=df.index)
    return metrics_df


def _numeric_summary(series: pd.Series) -> dict[str, float | int | None]:
    clean = pd.to_numeric(series, errors="coerce").dropna()
    if clean.empty:
        return {
            "count": 0,
            "min": None,
            "p25": None,
            "median": None,
            "mean": None,
            "p75": None,
            "p95": None,
            "max": None,
        }
    q = clean.quantile([0.25, 0.50, 0.75, 0.95])
    return {
        "count": int(len(clean)),
        "min": round(float(clean.min()), 4),
        "p25": round(float(q.loc[0.25]), 4),
        "median": round(float(q.loc[0.50]), 4),
        "mean": round(float(clean.mean()), 4),
        "p75": round(float(q.loc[0.75]), 4),
        "p95": round(float(q.loc[0.95]), 4),
        "max": round(float(clean.max()), 4),
    }


def compute_cramers_v(x: pd.Series, y: pd.Series) -> float:
    """Compute bias-uncorrected Cramér's V association statistic between two discrete series."""
    valid = pd.DataFrame({"x": x, "y": y}).dropna()
    if valid.empty:
        return 0.0
    table = pd.crosstab(valid["x"], valid["y"]).to_numpy(dtype=float)
    n = table.sum()
    if n == 0 or table.shape[0] < 2 or table.shape[1] < 2:
        return 0.0
    row_sums = table.sum(axis=1, keepdims=True)
    col_sums = table.sum(axis=0, keepdims=True)
    expected = (row_sums @ col_sums) / n
    with np.errstate(divide="ignore", invalid="ignore"):
        chi2 = np.nansum(np.where(expected > 0, (table - expected) ** 2 / expected, 0.0))
    min_dim = min(table.shape[0] - 1, table.shape[1] - 1)
    if min_dim <= 0:
        return 0.0
    return round(float(math.sqrt(max(chi2 / (n * min_dim), 0.0))), 4)


def compute_normalized_mutual_info(x: pd.Series, y: pd.Series) -> float:
    """Compute normalized mutual information I(X;Y) / H(Y) indicating label shortcut strength."""
    valid = pd.DataFrame({"x": x, "y": y}).dropna()
    if valid.empty:
        return 0.0
    table = pd.crosstab(valid["x"], valid["y"]).to_numpy(dtype=float)
    n = table.sum()
    if n == 0:
        return 0.0
    pxy = table / n
    px = pxy.sum(axis=1, keepdims=True)
    py = pxy.sum(axis=0, keepdims=True)

    # Entropy of target y
    py_flat = py[py > 0]
    hy = float(-np.sum(py_flat * np.log2(py_flat)))
    if hy <= 0.0:
        return 0.0

    nz = pxy > 0
    mi = float(np.sum(pxy[nz] * np.log2(pxy[nz] / (px @ py)[nz])))
    return round(max(0.0, min(1.0, mi / hy)), 4)


def _class_slice_stats(
    df: pd.DataFrame,
    metrics_df: pd.DataFrame,
) -> dict[str, Any]:
    n = int(len(df))
    if n == 0:
        return {"count": 0}

    scheme_vc = metrics_df["scheme"].value_counts().head(10)
    tld_series = df["suffix"].fillna("").astype(str)
    tld_vc = tld_series[tld_series != ""].value_counts().head(15)
    dom_series = df["registrable_domain"].fillna("").astype(str)
    valid_doms = dom_series[dom_series != ""]
    dom_vc = valid_doms.value_counts()

    unique_hosts = int(df["hostname"].fillna("").astype(str).loc[lambda s: s != ""].nunique())
    unique_doms = int(dom_vc.shape[0])
    top1_share = round(float(dom_vc.iloc[0] / n) * 100.0, 4) if len(dom_vc) >= 1 else 0.0
    top10_share = round(float(dom_vc.head(10).sum() / n) * 100.0, 4) if len(dom_vc) >= 1 else 0.0
    top50_share = round(float(dom_vc.head(50).sum() / n) * 100.0, 4) if len(dom_vc) >= 1 else 0.0

    return {
        "count": n,
        "https_rate_pct": round(float(metrics_df["is_https"].mean()) * 100.0, 4),
        "http_rate_pct": round(float(metrics_df["is_http"].mean()) * 100.0, 4),
        "missing_scheme_rate_pct": round(float((~metrics_df["has_explicit_scheme"]).mean()) * 100.0, 4),
        "root_only_path_rate_pct": round(float((~metrics_df["has_nonroot_path"]).mean()) * 100.0, 4),
        "nonroot_path_rate_pct": round(float(metrics_df["has_nonroot_path"].mean()) * 100.0, 4),
        "has_query_rate_pct": round(float(metrics_df["has_query"].mean()) * 100.0, 4),
        "has_fragment_rate_pct": round(float(metrics_df["has_fragment"].mean()) * 100.0, 4),
        "is_ip_rate_pct": round(float(metrics_df["is_ip"].mean()) * 100.0, 4),
        "is_punycode_rate_pct": round(float(metrics_df["is_punycode"].mean()) * 100.0, 4),
        "has_explicit_port_rate_pct": round(float(metrics_df["has_explicit_port"].mean()) * 100.0, 4),
        "has_at_symbol_rate_pct": round(float(metrics_df["has_at_symbol"].mean()) * 100.0, 4),
        "hyphen_in_host_rate_pct": round(float(metrics_df["hyphen_in_host"].mean()) * 100.0, 4),
        "valid_url_rate_pct": round(float(metrics_df["is_valid_url"].mean()) * 100.0, 4),
        "url_length": _numeric_summary(metrics_df["url_length"]),
        "hostname_length": _numeric_summary(metrics_df["hostname_length"]),
        "subdomain_count": _numeric_summary(metrics_df["subdomain_count"]),
        "path_length": _numeric_summary(metrics_df["path_length"]),
        "path_depth": _numeric_summary(metrics_df["path_depth"]),
        "query_param_count": _numeric_summary(metrics_df["query_param_count"]),
        "digit_count": _numeric_summary(metrics_df["digit_count"]),
        "special_char_count": _numeric_summary(metrics_df["special_char_count"]),
        "scheme_counts": {str(k): int(v) for k, v in scheme_vc.items()},
        "unique_hostnames": unique_hosts,
        "unique_registrable_domains": unique_doms,
        "domain_diversity_ratio": round(unique_doms / n, 6) if n > 0 else 0.0,
        "urls_per_registrable_domain": _numeric_summary(dom_vc) if len(dom_vc) > 0 else _numeric_summary(pd.Series(dtype=float)),
        "top1_domain_share_pct": top1_share,
        "top10_domains_share_pct": top10_share,
        "top50_domains_share_pct": top50_share,
        "top_registrable_domains": {str(k): int(v) for k, v in dom_vc.head(15).items()},
        "top_tlds": {str(k): int(v) for k, v in tld_vc.items()},
    }


def compute_dataset_url_and_bias_audit(
    df: pd.DataFrame,
    metrics_df: pd.DataFrame | None = None,
) -> dict[str, Any]:
    """Compute overall + class-conditional URL structure, domain diversity, and bias indicators."""
    if metrics_df is None:
        metrics_df = compute_url_metrics_frame(df)

    total_rows = int(len(df))
    labeled_mask = df["standard_label"].isin([0, 1])
    labeled_df = df[labeled_mask]
    labeled_metrics = metrics_df.loc[labeled_df.index]

    legit_mask = labeled_df["standard_label"] == 0
    phish_mask = labeled_df["standard_label"] == 1

    overall = _class_slice_stats(df, metrics_df)
    legit_stats = _class_slice_stats(labeled_df[legit_mask], labeled_metrics[legit_mask])
    phish_stats = _class_slice_stats(labeled_df[phish_mask], labeled_metrics[phish_mask])

    # Cross-class registrable domains inside this single dataset
    legit_doms = set(
        d for d in labeled_df.loc[legit_mask, "registrable_domain"].fillna("").astype(str) if d != ""
    )
    phish_doms = set(
        d for d in labeled_df.loc[phish_mask, "registrable_domain"].fillna("").astype(str) if d != ""
    )
    shared_class_doms = sorted(legit_doms & phish_doms)

    # Bias / shortcut association metrics (only meaningful when both classes are present)
    bias_diagnostics: dict[str, Any] = {
        "both_classes_present": bool(legit_mask.any() and phish_mask.any()),
        "domains_in_both_classes_count": len(shared_class_doms),
        "sample_domains_in_both_classes": shared_class_doms[:20],
    }

    if legit_mask.any() and phish_mask.any():
        y = labeled_df["standard_label"].astype(int)
        # Collapse rare TLDs into "other" to compute Cramér's V / NMI cleanly
        top20_tlds = set(labeled_df["suffix"].fillna("").astype(str).value_counts().head(20).index)
        tld_bucket = labeled_df["suffix"].fillna("").astype(str).where(
            labeled_df["suffix"].fillna("").astype(str).isin(top20_tlds), "other"
        )

        https_gap = round(legit_stats["https_rate_pct"] - phish_stats["https_rate_pct"], 4)
        root_gap = round(legit_stats["root_only_path_rate_pct"] - phish_stats["root_only_path_rate_pct"], 4)
        query_gap = round(phish_stats["has_query_rate_pct"] - legit_stats["has_query_rate_pct"], 4)
        missing_scheme_gap = round(
            abs(legit_stats["missing_scheme_rate_pct"] - phish_stats["missing_scheme_rate_pct"]), 4
        )

        # Total Variation Distance between top TLD distributions
        l_tld_dist = labeled_df.loc[legit_mask, "suffix"].fillna("").astype(str).value_counts(normalize=True)
        p_tld_dist = labeled_df.loc[phish_mask, "suffix"].fillna("").astype(str).value_counts(normalize=True)
        all_tlds = l_tld_dist.index.union(p_tld_dist.index)
        tld_tvd = round(
            0.5 * float(np.abs(l_tld_dist.reindex(all_tlds, fill_value=0.0) - p_tld_dist.reindex(all_tlds, fill_value=0.0)).sum()),
            4,
        )

        shortcut_scores = {
            "is_https": {
                "cramers_v": compute_cramers_v(labeled_metrics["is_https"], y),
                "nmi_with_label": compute_normalized_mutual_info(labeled_metrics["is_https"], y),
            },
            "has_nonroot_path": {
                "cramers_v": compute_cramers_v(labeled_metrics["has_nonroot_path"], y),
                "nmi_with_label": compute_normalized_mutual_info(labeled_metrics["has_nonroot_path"], y),
            },
            "has_query": {
                "cramers_v": compute_cramers_v(labeled_metrics["has_query"], y),
                "nmi_with_label": compute_normalized_mutual_info(labeled_metrics["has_query"], y),
            },
            "has_explicit_scheme": {
                "cramers_v": compute_cramers_v(labeled_metrics["has_explicit_scheme"], y),
                "nmi_with_label": compute_normalized_mutual_info(labeled_metrics["has_explicit_scheme"], y),
            },
            "is_ip": {
                "cramers_v": compute_cramers_v(labeled_metrics["is_ip"], y),
                "nmi_with_label": compute_normalized_mutual_info(labeled_metrics["is_ip"], y),
            },
            "tld_top20": {
                "cramers_v": compute_cramers_v(tld_bucket, y),
                "nmi_with_label": compute_normalized_mutual_info(tld_bucket, y),
            },
        }

        flags: list[str] = []
        if abs(https_gap) >= 25.0:
            flags.append(f"SEVERE_HTTPS_SHORTCUT_SKEW (legit-phish gap = {https_gap:+.1f} pp)")
        if abs(root_gap) >= 25.0:
            flags.append(f"SEVERE_ROOT_PATH_SKEW (legit-phish root-only gap = {root_gap:+.1f} pp)")
        if abs(query_gap) >= 20.0:
            flags.append(f"STRONG_QUERY_PRESENCE_SKEW (phish-legit gap = {query_gap:+.1f} pp)")
        if missing_scheme_gap >= 15.0:
            flags.append(f"SCHEME_FORMAT_INCONSISTENCY (missing-scheme gap = {missing_scheme_gap:.1f} pp)")
        if legit_stats["top10_domains_share_pct"] >= 25.0:
            flags.append(
                f"HIGH_LEGIT_DOMAIN_CONCENTRATION (top-10 legit domains = {legit_stats['top10_domains_share_pct']:.1f}%)"
            )
        if phish_stats["top10_domains_share_pct"] >= 25.0:
            flags.append(
                f"HIGH_PHISH_DOMAIN_CONCENTRATION (top-10 phish domains = {phish_stats['top10_domains_share_pct']:.1f}%)"
            )
        if tld_tvd >= 0.45:
            flags.append(f"HIGH_TLD_DISTRIBUTION_DIVERGENCE (TVD = {tld_tvd:.3f})")

        bias_diagnostics.update(
            {
                "https_rate_gap_legit_minus_phish_pp": https_gap,
                "root_only_rate_gap_legit_minus_phish_pp": root_gap,
                "has_query_rate_gap_phish_minus_legit_pp": query_gap,
                "missing_scheme_abs_gap_pp": missing_scheme_gap,
                "tld_total_variation_distance": tld_tvd,
                "shortcut_associations": shortcut_scores,
                "bias_warning_flags": flags,
            }
        )

    return {
        "total_rows": total_rows,
        "labeled_rows": int(len(labeled_df)),
        "class_counts": {
            "legitimate_0": int(legit_mask.sum()),
            "phishing_1": int(phish_mask.sum()),
            "unmapped_or_missing": int((~labeled_mask).sum()),
        },
        "class_percentages": {
            "legitimate_0_pct": round((int(legit_mask.sum()) / total_rows) * 100.0, 4) if total_rows else 0.0,
            "phishing_1_pct": round((int(phish_mask.sum()) / total_rows) * 100.0, 4) if total_rows else 0.0,
        },
        "overall": overall,
        "legitimate_0": legit_stats,
        "phishing_1": phish_stats,
        "bias_diagnostics": bias_diagnostics,
    }


def analyze_grouped_split_feasibility(
    deduped_df: pd.DataFrame,
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    seed: int = 42,
) -> dict[str, Any]:
    """Simulate a deterministic 70/15/15 domain-grouped split and verify zero leakage.

    This is strictly a Block 2 feasibility diagnostic; final partitions are
    not locked until Block 3 after candidate corpus approval.
    """
    if not math.isclose(train_ratio + val_ratio + test_ratio, 1.0, abs_tol=1e-6):
        raise ValueError("Split ratios must sum to 1.0")

    labeled = deduped_df[deduped_df["standard_label"].isin([0, 1])].copy()
    has_group = labeled["registrable_domain"].fillna("").astype(str) != ""
    ungroupable_rows = int((~has_group).sum())
    work = labeled[has_group].copy()

    if work.empty or work["standard_label"].nunique() < 2:
        return {
            "feasible": False,
            "verdict": "not_applicable_single_class_or_empty",
            "eligible_rows": int(len(work)),
            "ungroupable_rows_missing_registrable_domain": ungroupable_rows,
        }

    # Summarize each registrable domain group using fully vectorized integer aggregation
    work["_is_phish"] = (work["standard_label"] == 1).astype("int32")
    work["_is_legit"] = (work["standard_label"] == 0).astype("int32")
    grp_agg = (
        work.groupby("registrable_domain", observed=True)
        .agg(
            n_rows=("_is_phish", "size"),
            n_phish=("_is_phish", "sum"),
            n_legit=("_is_legit", "sum"),
        )
        .reset_index()
    )

    total_rows = int(grp_agg["n_rows"].sum())
    total_phish = int(grp_agg["n_phish"].sum())
    total_legit = int(grp_agg["n_legit"].sum())
    total_groups = int(len(grp_agg))

    # Deterministic tie-breaking via RNG seeded hash, sorted largest groups first
    # so giant domains are placed first to minimize split imbalance.
    rng = np.random.default_rng(seed)
    grp_agg["_tie"] = rng.random(len(grp_agg))
    grp_agg = grp_agg.sort_values(by=["n_rows", "_tie"], ascending=[False, True]).reset_index(drop=True)

    targets = {
        "train": (train_ratio * total_rows, train_ratio * total_legit, train_ratio * total_phish),
        "val": (val_ratio * total_rows, val_ratio * total_legit, val_ratio * total_phish),
        "test": (test_ratio * total_rows, test_ratio * total_legit, test_ratio * total_phish),
    }
    current = {k: [0.0, 0.0, 0.0] for k in targets}  # [rows, legit, phish]
    group_to_split: dict[str, str] = {}

    for row in grp_agg.itertuples(index=False):
        best_split = "train"
        best_cost = float("inf")
        for sname, (t_r, t_l, t_p) in targets.items():
            c_r, c_l, c_p = current[sname]
            # Normalized squared deficit cost across total rows + both classes
            err_r = ((c_r + row.n_rows - t_r) / max(t_r, 1.0)) ** 2
            err_l = ((c_l + row.n_legit - t_l) / max(t_l, 1.0)) ** 2
            err_p = ((c_p + row.n_phish - t_p) / max(t_p, 1.0)) ** 2
            # Also subtract current error so we pick the split with maximum marginal improvement
            cur_err = (
                ((c_r - t_r) / max(t_r, 1.0)) ** 2
                + ((c_l - t_l) / max(t_l, 1.0)) ** 2
                + ((c_p - t_p) / max(t_p, 1.0)) ** 2
            )
            delta_cost = (err_r + err_l + err_p) - cur_err
            if delta_cost < best_cost:
                best_cost = delta_cost
                best_split = sname

        group_to_split[row.registrable_domain] = best_split
        current[best_split][0] += row.n_rows
        current[best_split][1] += row.n_legit
        current[best_split][2] += row.n_phish

    work["split"] = work["registrable_domain"].map(group_to_split)

    # Verify zero leakage across every pair of splits
    split_domains = {
        s: set(work.loc[work["split"] == s, "registrable_domain"]) for s in ("train", "val", "test")
    }
    split_urls = {
        s: set(work.loc[work["split"] == s, "url_fingerprint"]) for s in ("train", "val", "test")
    }

    domain_overlaps = {
        "train_val": len(split_domains["train"] & split_domains["val"]),
        "train_test": len(split_domains["train"] & split_domains["test"]),
        "val_test": len(split_domains["val"] & split_domains["test"]),
    }
    url_overlaps = {
        "train_val": len(split_urls["train"] & split_urls["val"]),
        "train_test": len(split_urls["train"] & split_urls["test"]),
        "val_test": len(split_urls["val"] & split_urls["test"]),
    }

    max_group_rows = int(grp_agg["n_rows"].iloc[0])
    max_group_domain = str(grp_agg["registrable_domain"].iloc[0])
    max_group_share_pct = round((max_group_rows / total_rows) * 100.0, 4)

    split_summaries: dict[str, Any] = {}
    max_row_dev_pp = 0.0
    max_class_dev_pp = 0.0
    overall_phish_pct = (total_phish / total_rows) * 100.0

    for sname, expected_ratio in (("train", train_ratio), ("val", val_ratio), ("test", test_ratio)):
        sub = work[work["split"] == sname]
        n_s = int(len(sub))
        n_g = len(split_domains[sname])
        n_p = int((sub["standard_label"] == 1).sum())
        n_l = int((sub["standard_label"] == 0).sum())
        row_pct = (n_s / total_rows) * 100.0
        phish_pct = (n_p / n_s) * 100.0 if n_s else 0.0
        max_row_dev_pp = max(max_row_dev_pp, abs(row_pct - expected_ratio * 100.0))
        max_class_dev_pp = max(max_class_dev_pp, abs(phish_pct - overall_phish_pct))
        split_summaries[sname] = {
            "rows": n_s,
            "row_share_pct": round(row_pct, 4),
            "target_row_share_pct": round(expected_ratio * 100.0, 2),
            "registrable_domains": n_g,
            "domain_share_pct": round((n_g / total_groups) * 100.0, 4),
            "legitimate_0": n_l,
            "phishing_1": n_p,
            "phishing_rate_pct": round(phish_pct, 4),
        }

    zero_leakage = all(v == 0 for v in domain_overlaps.values()) and all(
        v == 0 for v in url_overlaps.values()
    )

    if not zero_leakage:
        verdict = "failed_leakage_check"
    elif max_group_share_pct > 15.0 or max_row_dev_pp > 5.0 or max_class_dev_pp > 5.0:
        verdict = "high_concentration_risk"
    elif max_group_share_pct > 5.0 or max_row_dev_pp > 1.5 or max_class_dev_pp > 1.5:
        verdict = "feasible_with_caveats"
    else:
        verdict = "feasible"

    return {
        "feasible": zero_leakage and verdict in {"feasible", "feasible_with_caveats"},
        "verdict": verdict,
        "eligible_rows": total_rows,
        "eligible_registrable_domains": total_groups,
        "ungroupable_rows_missing_registrable_domain": ungroupable_rows,
        "overall_phishing_rate_pct": round(overall_phish_pct, 4),
        "largest_single_domain": max_group_domain,
        "largest_single_domain_rows": max_group_rows,
        "largest_single_domain_share_pct": max_group_share_pct,
        "max_split_row_deviation_pp": round(max_row_dev_pp, 4),
        "max_split_class_deviation_pp": round(max_class_dev_pp, 4),
        "zero_leakage_verified": zero_leakage,
        "domain_overlaps": domain_overlaps,
        "canonical_url_overlaps": url_overlaps,
        "splits": split_summaries,
    }
