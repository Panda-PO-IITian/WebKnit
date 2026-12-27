"""Subgroup performance evaluation with minimum-sample stability guardrails."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd

from ml.data.domain_extraction import extract_domain_info
from ml.evaluation.classification_metrics import compute_binary_classification_metrics

_STANDARD_GENERIC_TLDS = {"org", "net", "edu", "gov", "mil", "int"}


def _bucket_tld(registrable_domain: str, is_ip: int) -> str:
    if is_ip == 1:
        return "ip_literal_no_tld"
    info = extract_domain_info(registrable_domain)
    sfx = info.suffix
    if not sfx:
        return "unknown_suffix"
    if sfx == "com":
        return "tld_com"
    if sfx in _STANDARD_GENERIC_TLDS:
        return "tld_org_net_edu_gov"
    if "." in sfx or len(sfx) == 2:
        return "tld_cctld_or_multipart"
    return "tld_other_gtld"


def build_subgroup_attributes(
    meta_df: pd.DataFrame,
    features_df: pd.DataFrame,
    is_https_arr: np.ndarray,
) -> pd.DataFrame:
    """Build clean categorical subgroup labels for Section 13 evaluation."""
    dom_counts = meta_df["registrable_domain"].value_counts()
    is_multi_dom = meta_df["registrable_domain"].map(dom_counts) > 1

    url_len = features_df["url_length"].to_numpy()
    len_bucket = np.where(
        url_len < 30,
        "short_lt_30",
        np.where(url_len <= 75, "medium_30_to_75", "long_gt_75"),
    )

    tld_groups = [
        _bucket_tld(d, int(ip))
        for d, ip in zip(
            meta_df["registrable_domain"].astype(str).tolist(),
            features_df["is_ip_host"].to_numpy().tolist(),
            strict=False,
        )
    ]

    return pd.DataFrame(
        {
            "dataset_source": meta_df["dataset_id"].astype(str).to_numpy(),
            "scheme_group": np.where(is_https_arr == 1, "https", "http_or_other"),
            "path_group": np.where(features_df["path_segment_count"].to_numpy() == 0, "root_only", "has_path"),
            "query_group": np.where(features_df["query_length"].to_numpy() > 0, "query_bearing", "query_free"),
            "url_length_group": len_bucket,
            "ip_host_group": np.where(features_df["is_ip_host"].to_numpy() == 1, "ip_host", "domain_host"),
            "punycode_group": np.where(features_df["is_punycode"].to_numpy() == 1, "punycode_host", "ascii_host"),
            "tld_group": tld_groups,
            "domain_multiplicity": np.where(is_multi_dom.to_numpy(), "multi_url_domain", "single_url_domain"),
        },
        index=meta_df.index,
    )


def run_subgroup_evaluation(
    y_true: np.ndarray,
    y_score: np.ndarray,
    threshold: float,
    score_type: str,
    subgroup_df: pd.DataFrame,
    min_total: int = 100,
    min_per_class: int = 25,
) -> dict[str, Any]:
    """Evaluate locked predictions across every subgroup dimension with sample-size guardrails."""
    yt = np.asarray(y_true, dtype=np.int32)
    ys = np.asarray(y_score, dtype=np.float64)
    yp = (ys >= threshold).astype(np.int32)

    dimensions: dict[str, list[dict[str, Any]]] = {}
    for col in subgroup_df.columns:
        col_results: list[dict[str, Any]] = []
        vals = subgroup_df[col].astype(str).to_numpy()
        for grp_name in sorted(set(vals)):
            mask = vals == grp_name
            n_tot = int(mask.sum())
            yt_g = yt[mask]
            yp_g = yp[mask]
            ys_g = ys[mask]
            n_legit = int((yt_g == 0).sum())
            n_phish = int((yt_g == 1).sum())

            if n_tot < min_total:
                stability = f"insufficient_total_samples (n={n_tot} < {min_total})"
                stable_binary = False
            elif n_legit == 0 or n_phish == 0:
                stability = (
                    "single_class_subgroup_phishing_only"
                    if n_legit == 0
                    else "single_class_subgroup_legitimate_only"
                )
                stable_binary = False
            elif min(n_legit, n_phish) < min_per_class:
                stability = f"low_minority_class_count (min_class={min(n_legit, n_phish)} < {min_per_class})"
                stable_binary = False
            else:
                stability = "stable"
                stable_binary = True

            m = compute_binary_classification_metrics(yt_g, yp_g, ys_g, score_type=score_type)
            col_results.append(
                {
                    "subgroup_dimension": col,
                    "subgroup_value": grp_name,
                    "support_total": n_tot,
                    "support_legitimate_0": n_legit,
                    "support_phishing_1": n_phish,
                    "stability_status": stability,
                    "is_stable_two_class": stable_binary,
                    "accuracy": m["accuracy"],
                    "precision": m["precision"] if n_phish > 0 and (m["confusion_matrix"]["tp"] + m["confusion_matrix"]["fp"]) > 0 else None,
                    "recall": m["recall"] if n_phish > 0 else None,
                    "f1_score": m["f1_score"] if (n_phish > 0 and n_legit > 0) else None,
                    "specificity": m["specificity"] if n_legit > 0 else None,
                    "false_positive_rate": m["false_positive_rate"] if n_legit > 0 else None,
                    "roc_auc": m["roc_auc"] if stable_binary else None,
                    "pr_auc": m["pr_auc"] if stable_binary else None,
                    "false_alarms_fp": m["false_alarms_fp"],
                    "missed_phishing_fn": m["missed_phishing_fn"],
                }
            )
        dimensions[col] = col_results

    return {
        "min_total_rule": min_total,
        "min_per_class_rule": min_per_class,
        "dimensions": dimensions,
    }
