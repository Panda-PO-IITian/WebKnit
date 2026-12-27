"""False-positive and false-negative error analysis for validation and locked test sets."""

from __future__ import annotations

import re
from typing import Any

import numpy as np
import pandas as pd

_LOGIN_ACCOUNT_RE = re.compile(r"(?:login|signin|sign-in|account|auth|oauth|sso|password|profile)", re.I)
_REPUTABLE_PLATFORMS: frozenset[str] = frozenset(
    {
        "000webhostapp.com",
        "amazonaws.com",
        "azurewebsites.net",
        "blogspot.com",
        "cf-ipfs.com",
        "cloudflare-ipfs.com",
        "firebaseapp.com",
        "github.io",
        "google.com",
        "herokuapp.com",
        "ipfs.io",
        "netlify.app",
        "pages.dev",
        "repl.co",
        "vercel.app",
        "web.app",
        "weebly.com",
        "weeblysite.com",
        "wixsite.com",
        "wordpress.com",
    }
)


def _defang_url(url: str) -> str:
    return url.replace("https://", "hxxps://").replace("http://", "hxxp://")


def run_error_analysis(
    meta_df: pd.DataFrame,
    features_df: pd.DataFrame,
    is_https_arr: np.ndarray,
    y_true: np.ndarray,
    y_score: np.ndarray,
    threshold: float,
    max_export_per_error_type: int = 2500,
    seed: int = 42,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Build FP/FN error records and structured diagnostic category breakdowns."""
    yt = np.asarray(y_true, dtype=np.int32)
    ys = np.asarray(y_score, dtype=np.float64)
    yp = (ys >= threshold).astype(np.int32)

    fp_mask = (yt == 0) & (yp == 1)
    fn_mask = (yt == 1) & (yp == 0)
    n_fp = int(fp_mask.sum())
    n_fn = int(fn_mask.sum())

    work = meta_df[
        ["url_fingerprint", "dataset_id", "registrable_domain", "original_url", "standard_label"]
    ].copy()
    work["predicted_label"] = yp
    work["raw_score"] = np.round(ys, 6)
    work["is_https"] = is_https_arr
    for col in (
        "url_length",
        "path_segment_count",
        "query_length",
        "subdomain_count",
        "subdomain_to_host_ratio",
        "suspicious_keyword_count",
        "suspicious_keyword_in_host",
        "percent_encoded_count",
        "has_hex_or_long_encoded_run",
        "hostname_hyphen_count",
        "is_ip_host",
        "is_punycode",
        "has_explicit_port",
        "at_symbol_count",
    ):
        work[col] = features_df[col].to_numpy()

    fp_df = work[fp_mask].copy()
    fn_df = work[fn_mask].copy()

    # FP category audit (Section 12)
    fp_categories: dict[str, dict[str, Any]] = {}
    if n_fp > 0:
        urls_fp = fp_df["original_url"].astype(str)
        doms_fp = fp_df["registrable_domain"].astype(str)
        fp_checks = {
            "legitimate_login_or_account_page": urls_fp.str.contains(_LOGIN_ACCOUNT_RE, regex=True).to_numpy(),
            "deep_path_3plus_segments": (fp_df["path_segment_count"] >= 3).to_numpy(),
            "search_or_query_url": (fp_df["query_length"] > 0).to_numpy(),
            "http_legitimate_url": (fp_df["is_https"] == 0).to_numpy(),
            "long_or_nested_subdomain": (
                (fp_df["subdomain_count"] >= 2) | (fp_df["subdomain_to_host_ratio"] >= 0.45)
            ).to_numpy(),
            "cloud_or_platform_hosted_legit": doms_fp.isin(_REPUTABLE_PLATFORMS).to_numpy(),
            "unusual_valid_structure": (
                (fp_df["percent_encoded_count"] > 0)
                | (fp_df["at_symbol_count"] > 0)
                | (fp_df["has_explicit_port"] == 1)
                | (fp_df["url_length"] > 100)
            ).to_numpy(),
        }
        for cname, cmask in fp_checks.items():
            cnt = int(cmask.sum())
            fp_categories[cname] = {
                "count": cnt,
                "share_of_fps_pct": round((cnt / n_fp) * 100.0, 2),
            }

    # FN category audit (Section 12)
    fn_categories: dict[str, dict[str, Any]] = {}
    if n_fn > 0:
        doms_fn = fn_df["registrable_domain"].astype(str)
        fn_checks = {
            "https_phishing_url": (fn_df["is_https"] == 1).to_numpy(),
            "short_phishing_url_lt35": (fn_df["url_length"] < 35).to_numpy(),
            "keyword_bearing_phishing": (fn_df["suspicious_keyword_count"] >= 1).to_numpy(),
            "reputable_platform_hosted_phish": doms_fn.isin(_REPUTABLE_PLATFORMS).to_numpy(),
            "deceptive_or_nested_subdomain": (
                (fn_df["subdomain_count"] >= 2) | (fn_df["suspicious_keyword_in_host"] >= 1)
            ).to_numpy(),
            "encoded_or_hex_phishing": (
                (fn_df["percent_encoded_count"] > 0) | (fn_df["has_hex_or_long_encoded_run"] == 1)
            ).to_numpy(),
            "unusual_hostname_pattern": (
                (fn_df["hostname_hyphen_count"] >= 2)
                | (fn_df["is_ip_host"] == 1)
                | (fn_df["is_punycode"] == 1)
            ).to_numpy(),
        }
        for cname, cmask in fn_checks.items():
            cnt = int(cmask.sum())
            fn_categories[cname] = {
                "count": cnt,
                "share_of_fns_pct": round((cnt / n_fn) * 100.0, 2),
            }

    # Sample top high-confidence mistakes (defanged) for human inspection
    top_fp_samples = [
        {
            "dataset_id": str(r.dataset_id),
            "registrable_domain": str(r.registrable_domain),
            "raw_score": float(r.raw_score),
            "defanged_url": _defang_url(str(r.original_url))[:120],
        }
        for r in fp_df.sort_values("raw_score", ascending=False).head(15).itertuples(index=False)
    ]
    top_fn_samples = [
        {
            "dataset_id": str(r.dataset_id),
            "registrable_domain": str(r.registrable_domain),
            "raw_score": float(r.raw_score),
            "defanged_url": _defang_url(str(r.original_url))[:120],
        }
        for r in fn_df.sort_values("raw_score", ascending=True).head(15).itertuples(index=False)
    ]

    fp_top_domains = (
        fp_df["registrable_domain"].value_counts().head(15).to_dict() if n_fp > 0 else {}
    )
    fn_top_domains = (
        fn_df["registrable_domain"].value_counts().head(15).to_dict() if n_fn > 0 else {}
    )

    # Export bounded representative error dataset (preserving exact error types)
    fp_export = fp_df.assign(error_type="false_positive")
    fn_export = fn_df.assign(error_type="false_negative")
    if len(fp_export) > max_export_per_error_type:
        fp_export = fp_export.sample(n=max_export_per_error_type, random_state=seed)
    if len(fn_export) > max_export_per_error_type:
        fn_export = fn_export.sample(n=max_export_per_error_type, random_state=seed)
    error_export_df = pd.concat([fp_export, fn_export], ignore_index=True)

    summary = {
        "total_evaluated": int(len(yt)),
        "total_false_positives": n_fp,
        "total_false_negatives": n_fn,
        "false_positive_rate_pct": round((n_fp / max(int((yt == 0).sum()), 1)) * 100.0, 4),
        "false_negative_rate_pct": round((n_fn / max(int((yt == 1).sum()), 1)) * 100.0, 4),
        "fp_by_source": fp_df["dataset_id"].value_counts().to_dict() if n_fp > 0 else {},
        "fn_by_source": fn_df["dataset_id"].value_counts().to_dict() if n_fn > 0 else {},
        "fp_categories": fp_categories,
        "fn_categories": fn_categories,
        "fp_top_domains": {str(k): int(v) for k, v in fp_top_domains.items()},
        "fn_top_domains": {str(k): int(v) for k, v in fn_top_domains.items()},
        "high_confidence_fp_samples": top_fp_samples,
        "high_confidence_fn_samples": top_fn_samples,
        "exported_error_rows": int(len(error_export_df)),
    }
    return error_export_df, summary
