"""Run the complete WebKnit Block 2 dataset schema, quality, bias, overlap, and split audit.

Reads raw datasets strictly in read-only mode, writes standardized interim Parquet
tables under ``data/interim/`` if not already present (or when ``--force`` is set),
computes full schema/URL/domain/duplicate/conflict/lineage/bias/split audits,
writes all five required manifests in ``data/manifests/``, and generates audit
charts in ``reports/charts/``.

No machine-learning classifiers are trained in this script. All dataset URLs are
processed strictly locally as inert strings.
"""

from __future__ import annotations

import argparse
import gc
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.data.data_validation import compute_file_sha256, write_checksum_manifest
from ml.data.dataset_statistics import (
    analyze_grouped_split_feasibility,
    compute_dataset_url_and_bias_audit,
)
from ml.data.domain_extraction import get_psl_provenance
from ml.data.duplicate_detection import (
    audit_within_dataset_duplicates,
    compute_cross_dataset_overlap,
    deduplicate_preserving_lineage,
    detect_label_conflicts,
)
from ml.data.label_mapping import LABEL_MAP_SPEC
from ml.data.loading import (
    DATASET_REGISTRY,
    INTERIM_DATA_DIR,
    MANIFESTS_DIR,
    RAW_DATA_DIR,
    load_tabular_file,
)
from ml.data.schema_audit import audit_dataframe_schema
from ml.data.source_lineage import build_source_lineage_manifest, standardize_raw_url_dataset

CHARTS_DIR = PROJECT_ROOT / "reports" / "charts"
DOWNLOAD_RECEIPT_PATH = MANIFESTS_DIR / "download_receipt.json"

METRIC_COLUMNS = [
    "url_length",
    "scheme",
    "has_explicit_scheme",
    "is_https",
    "is_http",
    "hostname_length",
    "subdomain_count",
    "path_length",
    "path_depth",
    "has_nonroot_path",
    "has_query",
    "query_param_count",
    "has_fragment",
    "is_ip",
    "is_punycode",
    "has_explicit_port",
    "has_at_symbol",
    "has_double_slash_in_path",
    "hyphen_in_host",
    "percent_count",
    "digit_count",
    "special_char_count",
    "host_type",
    "is_valid_url",
]

SHORT_LABELS = {
    "uci_967_phiusiil": "UCI 967\nPhiUSIIL",
    "mendeley_legitphish": "LegitPhish\n(v2)",
    "mendeley_url_phish_v2": "URL-Phish\nV2",
    "mendeley_philegit_100k": "PhiLegit\n100K",
    "mendeley_phishing_2024_combined": "Mendeley 2024\nCombined",
    "mendeley_phishing_2024_phishing_only": "Mendeley 2024\nPhish-Only",
    "mendeley_phishing_2026": "Mendeley\nJan 2026",
    "uci_327_historical": "UCI 327\nHistorical",
}


def _load_receipt() -> dict[str, Any]:
    if DOWNLOAD_RECEIPT_PATH.exists():
        return json.loads(DOWNLOAD_RECEIPT_PATH.read_text(encoding="utf-8"))
    return {"datasets": {}}


def _generate_charts(
    quality_summary: dict[str, Any],
    overlap_report: dict[str, Any],
    split_feasibility: dict[str, Any],
) -> list[str]:
    """Render reproducible matplotlib audit charts into reports/charts/."""
    CHARTS_DIR.mkdir(parents=True, exist_ok=True)
    generated: list[str] = []
    per_ds = quality_summary["per_dataset_audit"]

    plt.rcParams.update(
        {
            "figure.dpi": 150,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.grid": True,
            "grid.alpha": 0.25,
            "font.size": 9,
        }
    )

    # 1. Class distribution across all 8 audited dataset files
    ds_ids = list(per_ds.keys())
    labels = [SHORT_LABELS.get(d, d) for d in ds_ids]
    legit_counts = [per_ds[d]["class_counts"]["legitimate_0"] for d in ds_ids]
    phish_counts = [per_ds[d]["class_counts"]["phishing_1"] for d in ds_ids]

    fig, ax = plt.subplots(figsize=(11, 5.2))
    x = np.arange(len(ds_ids))
    w = 0.38
    ax.bar(
        x - w / 2,
        [c / 1000 for c in legit_counts],
        w,
        label="Legitimate / Benign (0)",
        color="#2E7D32",
    )
    ax.bar(x + w / 2, [c / 1000 for c in phish_counts], w, label="Phishing (1)", color="#C62828")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Records (thousands)")
    ax.set_title("WebKnit Dataset Audit: Standardized Class Counts Across Candidate Sources")
    ax.legend()
    for i, (lc, pc) in enumerate(zip(legit_counts, phish_counts, strict=False)):
        ax.text(
            i - w / 2, lc / 1000 + 3, f"{lc / 1000:.1f}k", ha="center", va="bottom", fontsize=7.5
        )
        ax.text(
            i + w / 2, pc / 1000 + 3, f"{pc / 1000:.1f}k", ha="center", va="bottom", fontsize=7.5
        )
    fig.tight_layout()
    p1 = CHARTS_DIR / "01_dataset_class_distribution.png"
    fig.savefig(p1)
    plt.close(fig)
    generated.append(p1.relative_to(PROJECT_ROOT).as_posix())

    # 2. HTTPS & Root-Only Path Bias Comparison (two-class raw-URL datasets)
    dual_url_ds = [
        d
        for d in ds_ids
        if per_ds[d]["has_raw_urls"]
        and per_ds[d]["url_and_bias_audit"]["bias_diagnostics"].get("both_classes_present")
    ]
    if dual_url_ds:
        d_labels = [SHORT_LABELS.get(d, d) for d in dual_url_ds]
        x = np.arange(len(dual_url_ds))
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 4.8), sharey=True)

        l_https = [
            per_ds[d]["url_and_bias_audit"]["legitimate_0"]["https_rate_pct"] for d in dual_url_ds
        ]
        p_https = [
            per_ds[d]["url_and_bias_audit"]["phishing_1"]["https_rate_pct"] for d in dual_url_ds
        ]
        ax1.bar(x - w / 2, l_https, w, label="Legitimate (0)", color="#1565C0")
        ax1.bar(x + w / 2, p_https, w, label="Phishing (1)", color="#EF6C00")
        ax1.set_xticks(x)
        ax1.set_xticklabels(d_labels, fontsize=8)
        ax1.set_ylim(0, 112)
        ax1.set_ylabel("Percentage of Class URLs (%)")
        ax1.set_title("HTTPS Scheme Rate by Class (Shortcut Bias Check)")
        ax1.legend(loc="upper right")
        for i, (lv, pv) in enumerate(zip(l_https, p_https, strict=False)):
            ax1.text(i - w / 2, lv + 1.5, f"{lv:.1f}%", ha="center", va="bottom", fontsize=7.5)
            ax1.text(i + w / 2, pv + 1.5, f"{pv:.1f}%", ha="center", va="bottom", fontsize=7.5)

        l_root = [
            per_ds[d]["url_and_bias_audit"]["legitimate_0"]["root_only_path_rate_pct"]
            for d in dual_url_ds
        ]
        p_root = [
            per_ds[d]["url_and_bias_audit"]["phishing_1"]["root_only_path_rate_pct"]
            for d in dual_url_ds
        ]
        ax2.bar(x - w / 2, l_root, w, label="Legitimate (0)", color="#1565C0")
        ax2.bar(x + w / 2, p_root, w, label="Phishing (1)", color="#EF6C00")
        ax2.set_xticks(x)
        ax2.set_xticklabels(d_labels, fontsize=8)
        ax2.set_title("Root-Only URL Path Rate by Class (No Subpath)")
        ax2.legend(loc="upper right")
        for i, (lv, pv) in enumerate(zip(l_root, p_root, strict=False)):
            ax2.text(i - w / 2, lv + 1.5, f"{lv:.1f}%", ha="center", va="bottom", fontsize=7.5)
            ax2.text(i + w / 2, pv + 1.5, f"{pv:.1f}%", ha="center", va="bottom", fontsize=7.5)

        fig.suptitle(
            "Collection-Bias Audit: HTTPS & Root-Path Separation Across Raw-URL Datasets", y=1.02
        )
        fig.tight_layout()
        p2 = CHARTS_DIR / "02_https_and_root_path_bias.png"
        fig.savefig(p2, bbox_inches="tight")
        plt.close(fig)
        generated.append(p2.relative_to(PROJECT_ROOT).as_posix())

        # 3. URL Length (Median) & Query-String Rate by Class
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 4.8))
        l_len = [
            per_ds[d]["url_and_bias_audit"]["legitimate_0"]["url_length"]["median"] or 0
            for d in dual_url_ds
        ]
        p_len = [
            per_ds[d]["url_and_bias_audit"]["phishing_1"]["url_length"]["median"] or 0
            for d in dual_url_ds
        ]
        ax1.bar(x - w / 2, l_len, w, label="Legitimate (0)", color="#2E7D32")
        ax1.bar(x + w / 2, p_len, w, label="Phishing (1)", color="#C62828")
        ax1.set_xticks(x)
        ax1.set_xticklabels(d_labels, fontsize=8)
        ax1.set_ylabel("Median URL Length (characters)")
        ax1.set_title("Median URL Length by Class")
        ax1.legend()
        for i, (lv, pv) in enumerate(zip(l_len, p_len, strict=False)):
            ax1.text(i - w / 2, lv + 1, f"{lv:.0f}", ha="center", va="bottom", fontsize=7.5)
            ax1.text(i + w / 2, pv + 1, f"{pv:.0f}", ha="center", va="bottom", fontsize=7.5)

        l_qry = [
            per_ds[d]["url_and_bias_audit"]["legitimate_0"]["has_query_rate_pct"]
            for d in dual_url_ds
        ]
        p_qry = [
            per_ds[d]["url_and_bias_audit"]["phishing_1"]["has_query_rate_pct"] for d in dual_url_ds
        ]
        ax2.bar(x - w / 2, l_qry, w, label="Legitimate (0)", color="#2E7D32")
        ax2.bar(x + w / 2, p_qry, w, label="Phishing (1)", color="#C62828")
        ax2.set_xticks(x)
        ax2.set_xticklabels(d_labels, fontsize=8)
        ax2.set_ylabel("URLs Containing Query String (%)")
        ax2.set_title("Query-String Presence Rate by Class")
        ax2.legend()
        for i, (lv, pv) in enumerate(zip(l_qry, p_qry, strict=False)):
            ax2.text(i - w / 2, lv + 0.5, f"{lv:.1f}%", ha="center", va="bottom", fontsize=7.5)
            ax2.text(i + w / 2, pv + 0.5, f"{pv:.1f}%", ha="center", va="bottom", fontsize=7.5)

        fig.tight_layout()
        p3 = CHARTS_DIR / "03_url_length_and_query_comparison.png"
        fig.savefig(p3, bbox_inches="tight")
        plt.close(fig)
        generated.append(p3.relative_to(PROJECT_ROOT).as_posix())

    # 4. Cross-dataset canonical URL overlap percentage heatmap
    ov_ds = overlap_report.get("datasets", [])
    if ov_ds:
        n = len(ov_ds)
        mat = np.zeros((n, n), dtype=float)
        for i, a in enumerate(ov_ds):
            for j, b in enumerate(ov_ds):
                mat[i, j] = overlap_report["pairwise"][a][b]["canonical_pct_of_row_dataset"]
        fig, ax = plt.subplots(figsize=(9.5, 7.5))
        im = ax.imshow(mat, cmap="YlOrRd", vmin=0, vmax=100)
        ov_labels = [SHORT_LABELS.get(d, d).replace("\n", " ") for d in ov_ds]
        ax.set_xticks(np.arange(n))
        ax.set_yticks(np.arange(n))
        ax.set_xticklabels(ov_labels, rotation=32, ha="right", fontsize=8.5)
        ax.set_yticks(np.arange(n))
        ax.set_yticklabels(ov_labels, fontsize=8.5)
        ax.set_title(
            "Cross-Dataset Canonical URL Overlap (% of Row Dataset Found in Column Dataset)"
        )
        for i in range(n):
            for j in range(n):
                val = mat[i, j]
                txt_color = "white" if val >= 55 else "black"
                ax.text(j, i, f"{val:.1f}%", ha="center", va="center", color=txt_color, fontsize=8)
        fig.colorbar(im, ax=ax, label="Canonical URL Overlap (%)")
        fig.tight_layout()
        p4 = CHARTS_DIR / "04_cross_dataset_overlap_heatmap.png"
        fig.savefig(p4, bbox_inches="tight")
        plt.close(fig)
        generated.append(p4.relative_to(PROJECT_ROOT).as_posix())

    # 5. Domain diversity & Top-10 concentration by class
    if dual_url_ds:
        d_labels = [SHORT_LABELS.get(d, d) for d in dual_url_ds]
        x = np.arange(len(dual_url_ds))
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 4.8))
        l_doms = [
            per_ds[d]["url_and_bias_audit"]["legitimate_0"]["unique_registrable_domains"] / 1000
            for d in dual_url_ds
        ]
        p_doms = [
            per_ds[d]["url_and_bias_audit"]["phishing_1"]["unique_registrable_domains"] / 1000
            for d in dual_url_ds
        ]
        ax1.bar(x - w / 2, l_doms, w, label="Legitimate (0)", color="#00695C")
        ax1.bar(x + w / 2, p_doms, w, label="Phishing (1)", color="#AD1457")
        ax1.set_xticks(x)
        ax1.set_xticklabels(d_labels, fontsize=8)
        ax1.set_ylabel("Unique Registrable Domains (thousands)")
        ax1.set_title("Registrable-Domain Diversity by Class")
        ax1.legend()

        l_top10 = [
            per_ds[d]["url_and_bias_audit"]["legitimate_0"]["top10_domains_share_pct"]
            for d in dual_url_ds
        ]
        p_top10 = [
            per_ds[d]["url_and_bias_audit"]["phishing_1"]["top10_domains_share_pct"]
            for d in dual_url_ds
        ]
        ax2.bar(x - w / 2, l_top10, w, label="Legitimate (0)", color="#00695C")
        ax2.bar(x + w / 2, p_top10, w, label="Phishing (1)", color="#AD1457")
        ax2.set_xticks(x)
        ax2.set_xticklabels(d_labels, fontsize=8)
        ax2.set_ylabel("Share Held by Top-10 Domains (%)")
        ax2.set_title("Top-10 Registrable-Domain Concentration by Class")
        ax2.legend()
        for i, (lv, pv) in enumerate(zip(l_top10, p_top10, strict=False)):
            ax2.text(i - w / 2, lv + 0.8, f"{lv:.1f}%", ha="center", va="bottom", fontsize=7.5)
            ax2.text(i + w / 2, pv + 0.8, f"{pv:.1f}%", ha="center", va="bottom", fontsize=7.5)

        fig.tight_layout()
        p5 = CHARTS_DIR / "05_domain_concentration_and_diversity.png"
        fig.savefig(p5, bbox_inches="tight")
        plt.close(fig)
        generated.append(p5.relative_to(PROJECT_ROOT).as_posix())

    # 6. Preliminary 70/15/15 grouped-split feasibility check
    feas_ds = [d for d, info in split_feasibility.items() if info.get("splits")]
    if feas_ds:
        f_labels = [SHORT_LABELS.get(d, d) for d in feas_ds]
        x = np.arange(len(feas_ds))
        train_pcts = [split_feasibility[d]["splits"]["train"]["row_share_pct"] for d in feas_ds]
        val_pcts = [split_feasibility[d]["splits"]["val"]["row_share_pct"] for d in feas_ds]
        test_pcts = [split_feasibility[d]["splits"]["test"]["row_share_pct"] for d in feas_ds]

        fig, ax = plt.subplots(figsize=(10.5, 4.8))
        ax.bar(x, train_pcts, label="Train (Target 70%)", color="#1E88E5")
        ax.bar(x, val_pcts, bottom=train_pcts, label="Validation (Target 15%)", color="#FB8C00")
        bottom_test = [t + v for t, v in zip(train_pcts, val_pcts, strict=False)]
        ax.bar(x, test_pcts, bottom=bottom_test, label="Test (Target 15%)", color="#43A047")
        ax.axhline(70, color="#0D47A1", linestyle="--", linewidth=1, alpha=0.7)
        ax.axhline(85, color="#E65100", linestyle="--", linewidth=1, alpha=0.7)
        ax.set_xticks(x)
        ax.set_xticklabels(f_labels, fontsize=8.5)
        ax.set_ylabel("Row Share (%)")
        ax.set_ylim(0, 105)
        ax.set_title(
            "Preliminary 70/15/15 Registrable-Domain Grouped Split Feasibility (Zero Leakage)"
        )
        ax.legend(loc="lower right")
        fig.tight_layout()
        p6 = CHARTS_DIR / "06_grouped_split_feasibility.png"
        fig.savefig(p6, bbox_inches="tight")
        plt.close(fig)
        generated.append(p6.relative_to(PROJECT_ROOT).as_posix())

    return generated


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run deep dataset audit and generate manifests + charts for WebKnit."
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Recompute interim Parquet files from raw data even if cached interim files exist.",
    )
    parser.add_argument(
        "--skip-charts",
        action="store_true",
        help="Skip generating matplotlib PNG charts under reports/charts/.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    t0 = time.perf_counter()
    INTERIM_DATA_DIR.mkdir(parents=True, exist_ok=True)
    MANIFESTS_DIR.mkdir(parents=True, exist_ok=True)

    receipt = _load_receipt()
    receipt_ds = receipt.get("datasets", {})

    # 1. Write SHA-256 checksums for ALL files inside data/raw/
    raw_files = sorted(p for p in RAW_DATA_DIR.rglob("*") if p.is_file())
    checksum_map = write_checksum_manifest(
        PROJECT_ROOT, raw_files, MANIFESTS_DIR / "dataset_checksums.sha256"
    )
    print(
        f"[checksums] Recorded {len(checksum_map)} immutable raw files in dataset_checksums.sha256"
    )

    catalog_entries: list[dict[str, Any]] = []
    per_dataset_audit: dict[str, Any] = {}
    interim_slim_frames: dict[str, pd.DataFrame] = {}
    split_feasibility: dict[str, Any] = {}

    for ds_id, entry in DATASET_REGISTRY.items():
        ds_t0 = time.perf_counter()
        raw_path = PROJECT_ROOT / entry.relative_path
        if not raw_path.exists():
            print(f"WARNING: Missing raw file for {ds_id}: {raw_path}")
            continue

        print(f"\n=== Auditing [{ds_id}] ({entry.relative_path}) ===")
        raw_df, load_info = load_tabular_file(raw_path)
        schema_report = audit_dataframe_schema(
            raw_df,
            load_info,
            target_col=entry.label_column,
            url_col=entry.url_column,
        )
        print(
            f"  Schema: rows={schema_report['row_count']:,}, cols={schema_report['column_count']}, "
            f"missing_cells={schema_report['total_missing_cells']:,}, malformed={schema_report['malformed_line_count']}"
        )
        del raw_df
        gc.collect()

        rinfo = receipt_ds.get(entry.parent_receipt_id, {})
        file_size = raw_path.stat().st_size
        file_sha = checksum_map.get(entry.relative_path, compute_file_sha256(raw_path))
        spec = LABEL_MAP_SPEC[ds_id]

        # Build catalog entry with full Section 5 provenance fields
        receipt_files = rinfo.get("files") or []
        download_date = ""
        if receipt_files and isinstance(receipt_files[0], dict):
            download_date = receipt_files[0].get("downloaded_at_utc", "")

        catalog_entries.append(
            {
                "dataset_id": ds_id,
                "dataset_name": entry.display_name,
                "official_name": rinfo.get("official_name", entry.display_name),
                "official_url": rinfo.get("official_page_url", ""),
                "doi": rinfo.get("doi", ""),
                "version": entry.source_version,
                "contributors": rinfo.get("contributors", []),
                "licence": rinfo.get("licence", "CC BY 4.0"),
                "licence_source": rinfo.get("licence_source", rinfo.get("official_page_url", "")),
                "publication_date": rinfo.get("publication_date", ""),
                "last_updated": rinfo.get("last_updated", ""),
                "download_date_utc": download_date,
                "original_filename": raw_path.name,
                "relative_path": entry.relative_path,
                "downloaded_file_size_bytes": file_size,
                "sha256_checksum": file_sha,
                "number_of_source_files_in_publication": len(receipt_files),
                "published_record_count": entry.published_record_count,
                "actual_downloaded_record_count": schema_report["row_count"],
                "record_count_discrepancy": schema_report["row_count"]
                - entry.published_record_count,
                "original_column_names": schema_report["columns"],
                "original_label_column": entry.label_column,
                "original_label_meanings": spec.mapping,
                "availability_of_raw_urls": entry.has_raw_urls,
                "raw_url_column": entry.url_column,
                "presence_of_timestamps": len(schema_report["timestamp_columns_detected"]) > 0,
                "timestamp_columns_detected": schema_report["timestamp_columns_detected"],
                "reported_collection_sources": entry.reported_collection_sources,
                "collection_timeframe": entry.collection_timeframe,
                "known_limitations": entry.known_limitations,
            }
        )

        if not entry.has_raw_urls:
            # Historical EDA dataset (UCI 327)
            legit_cnt = schema_report["target"]["value_counts"].get("1", 0)
            phish_cnt = schema_report["target"]["value_counts"].get("-1", 0)
            per_dataset_audit[ds_id] = {
                "dataset_id": ds_id,
                "display_name": entry.display_name,
                "has_raw_urls": False,
                "schema_audit": schema_report,
                "class_counts": {
                    "legitimate_0": int(legit_cnt),
                    "phishing_1": int(phish_cnt),
                    "unmapped_or_missing": int(schema_report["target"]["missing_target_count"]),
                },
                "audit_runtime_seconds": round(time.perf_counter() - ds_t0, 2),
            }
            continue

        # Standardize / load interim Parquet for raw-URL dataset
        interim_path = INTERIM_DATA_DIR / f"{ds_id}.parquet"
        if interim_path.exists() and not args.force:
            print(
                f"  Loading cached standardized interim table: {interim_path.relative_to(PROJECT_ROOT)}"
            )
            interim_df = pd.read_parquet(interim_path)
            label_summary = {
                "dataset_id": ds_id,
                "label_column": entry.label_column,
                "total_rows": int(len(interim_df)),
                "mapped_legitimate_0": int((interim_df["standard_label"] == 0).sum()),
                "mapped_phishing_1": int((interim_df["standard_label"] == 1).sum()),
                "unmapped_or_missing_rows": int(interim_df["standard_label"].isna().sum()),
            }
        else:
            print("  Standardizing URLs, extracting PSL domains, and computing inert metrics ...")
            interim_df, label_summary = standardize_raw_url_dataset(entry, PROJECT_ROOT)
            interim_df.to_parquet(interim_path, index=False, compression="snappy")
            print(
                f"  Saved interim Parquet ({interim_path.stat().st_size / (1024 * 1024):.2f} MiB): "
                f"{interim_path.relative_to(PROJECT_ROOT)}"
            )

        dup_report = audit_within_dataset_duplicates(interim_df)
        metrics_view = interim_df[METRIC_COLUMNS]
        url_bias_report = compute_dataset_url_and_bias_audit(interim_df, metrics_df=metrics_view)

        # Preliminary grouped-split feasibility on clean deduplicated single-source candidate
        deduped_single, _ = deduplicate_preserving_lineage(interim_df)
        split_report = analyze_grouped_split_feasibility(deduped_single)
        split_feasibility[ds_id] = split_report

        print(
            f"  URLs: unique_canon={dup_report['unique_canonical_urls']:,}, "
            f"canon_dups={dup_report['canonical_duplicate_rows']:,}, "
            f"conflicts={dup_report['within_dataset_conflict_urls']:,}, "
            f"domains={dup_report['unique_registrable_domains']:,}, "
            f"split_verdict={split_report['verdict']}"
        )

        per_dataset_audit[ds_id] = {
            "dataset_id": ds_id,
            "display_name": entry.display_name,
            "has_raw_urls": True,
            "interim_parquet_path": interim_path.relative_to(PROJECT_ROOT).as_posix(),
            "interim_parquet_size_bytes": interim_path.stat().st_size,
            "schema_audit": schema_report,
            "label_mapping_summary": label_summary,
            "class_counts": url_bias_report["class_counts"],
            "within_dataset_duplicates": dup_report,
            "url_and_bias_audit": url_bias_report,
            "preliminary_split_feasibility": split_report,
            "audit_runtime_seconds": round(time.perf_counter() - ds_t0, 2),
        }

        # Keep only lean columns in RAM for cross-dataset overlap & conflict audit
        slim_cols = [
            "dataset_id",
            "source_file",
            "original_record_id",
            "original_url",
            "normalized_url",
            "url_fingerprint",
            "hostname",
            "registrable_domain",
            "original_label",
            "standard_label",
        ]
        interim_slim_frames[ds_id] = interim_df[slim_cols].copy()
        del interim_df, deduped_single
        gc.collect()

    print("\n=== Computing Cross-Dataset Overlap & Label Conflicts ===")
    overlap_report = compute_cross_dataset_overlap(interim_slim_frames)
    combined_slim = pd.concat(list(interim_slim_frames.values()), ignore_index=True)
    _, conflict_summary = detect_label_conflicts(combined_slim)
    print(
        f"  Cross-source/total conflicting canonical URLs: "
        f"{conflict_summary['total_conflicting_canonical_urls']:,} "
        f"({conflict_summary['total_conflicting_rows']:,} rows; "
        f"within={conflict_summary['within_source_conflict_urls']:,}, "
        f"cross={conflict_summary['cross_source_conflict_urls']:,})"
    )

    # Also compute overlap specifically for Dataset F phishing vs Dataset E phishing-only & combined
    lineage_manifest = build_source_lineage_manifest(overlap_report)

    # Save manifests
    catalog_manifest = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "total_dataset_tables": len(catalog_entries),
        "psl_domain_extraction_provenance": get_psl_provenance(),
        "datasets": catalog_entries,
    }
    (MANIFESTS_DIR / "dataset_catalog.json").write_text(
        json.dumps(catalog_manifest, indent=2), encoding="utf-8"
    )

    label_mappings_manifest = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "common_internal_convention": {
            "0": "legitimate / benign",
            "1": "phishing",
            "null": "unmapped / missing (audited explicitly, never silently coerced)",
        },
        "datasets": {ds_id: spec.to_dict() for ds_id, spec in LABEL_MAP_SPEC.items()},
    }
    (MANIFESTS_DIR / "label_mappings.json").write_text(
        json.dumps(label_mappings_manifest, indent=2), encoding="utf-8"
    )

    lineage_manifest["generated_at_utc"] = datetime.now(UTC).isoformat()
    (MANIFESTS_DIR / "source_lineage.json").write_text(
        json.dumps(lineage_manifest, indent=2), encoding="utf-8"
    )

    quality_summary = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "total_audit_runtime_seconds": round(time.perf_counter() - t0, 2),
        "psl_domain_extraction_provenance": get_psl_provenance(),
        "per_dataset_audit": per_dataset_audit,
        "cross_dataset_overlap": overlap_report,
        "label_conflict_summary": conflict_summary,
        "preliminary_grouped_split_feasibility": split_feasibility,
    }

    chart_paths: list[str] = []
    if not args.skip_charts:
        print("\n=== Generating Audit Charts ===")
        chart_paths = _generate_charts(quality_summary, overlap_report, split_feasibility)
        for cp in chart_paths:
            print(f"  Saved chart: {cp}")
    quality_summary["generated_charts"] = chart_paths
    quality_summary["total_audit_runtime_seconds"] = round(time.perf_counter() - t0, 2)

    (MANIFESTS_DIR / "data_quality_summary.json").write_text(
        json.dumps(quality_summary, indent=2), encoding="utf-8"
    )

    print(
        f"\nAudit complete in {quality_summary['total_audit_runtime_seconds']:.2f}s. "
        f"Manifests written under data/manifests/."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
