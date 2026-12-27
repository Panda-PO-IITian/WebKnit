"""Dataset source-lineage tracking and parent-child relationship analysis."""

from __future__ import annotations

from typing import Any

import pandas as pd

from ml.data.label_mapping import LABEL_MAP_SPEC, map_labels
from ml.data.loading import DatasetFileEntry, iter_csv_chunks
from ml.data.url_normalization import parse_url_record

DOCUMENTED_LINEAGE_EDGES: list[dict[str, Any]] = [
    {
        "parent_dataset_id": "uci_967_phiusiil",
        "child_dataset_id": "mendeley_philegit_100k",
        "relationship_type": "documented_parent_source",
        "evidence": (
            "PhiLegit-100K official description and README explicitly state it was "
            "constructed by integrating PhiUSIIL (Prasad & Chandra, 2024) and "
            "LegitPhish (Potpelwar et al., 2025)."
        ),
        "merging_risk": (
            "Combining PhiLegit-100K with PhiUSIIL would duplicate URLs and inflate "
            "evaluation metrics if split naively."
        ),
    },
    {
        "parent_dataset_id": "mendeley_legitphish",
        "child_dataset_id": "mendeley_philegit_100k",
        "relationship_type": "documented_parent_source",
        "evidence": (
            "PhiLegit-100K official description and README explicitly state it was "
            "constructed by integrating PhiUSIIL (Prasad & Chandra, 2024) and "
            "LegitPhish (Potpelwar et al., 2025)."
        ),
        "merging_risk": (
            "Combining PhiLegit-100K with LegitPhish duplicates URLs and inherits "
            "LegitPhish's Wikipedia/Stack Overflow legitimate-source bias."
        ),
    },
    {
        "parent_dataset_id": "mendeley_phishing_2024_combined",
        "child_dataset_id": "mendeley_phishing_2024_phishing_only",
        "relationship_type": "same_publication_companion_file",
        "evidence": (
            "Both 'URL dataset.csv' and 'Phishing URLs.csv' are distributed inside "
            "Mendeley DOI 10.17632/vfszbj9b36.1; empirical overlap must be measured "
            "before treating them as separate pools."
        ),
        "merging_risk": (
            "Treating companion files from the same DOI as independent datasets "
            "introduces massive exact-URL and domain leakage."
        ),
    },
]


def build_source_lineage_manifest(
    overlap_report: dict[str, Any],
    overlap_threshold_pct: float = 5.0,
) -> dict[str, Any]:
    """Combine documented lineage edges with empirically detected high-overlap links."""
    pairwise = overlap_report.get("pairwise", {})
    names = overlap_report.get("datasets", [])

    empirical_edges: list[dict[str, Any]] = []
    for i, ds_a in enumerate(names):
        for j, ds_b in enumerate(names):
            if i >= j:
                continue
            ab = pairwise.get(ds_a, {}).get(ds_b, {})
            ba = pairwise.get(ds_b, {}).get(ds_a, {})
            canon_ov = int(ab.get("canonical_url_overlap", 0))
            dom_ov = int(ab.get("registrable_domain_overlap", 0))
            pct_a = float(ab.get("canonical_pct_of_row_dataset", 0.0))
            pct_b = float(ba.get("canonical_pct_of_row_dataset", 0.0))
            dom_pct_a = float(ab.get("domain_pct_of_row_dataset", 0.0))
            dom_pct_b = float(ba.get("domain_pct_of_row_dataset", 0.0))

            if max(pct_a, pct_b) >= overlap_threshold_pct or canon_ov >= 1000:
                if pct_a >= 90.0 and pct_b < 90.0:
                    inferred_rel = f"{ds_a} is largely a subset of {ds_b}"
                elif pct_b >= 90.0 and pct_a < 90.0:
                    inferred_rel = f"{ds_b} is largely a subset of {ds_a}"
                elif pct_a >= 90.0 and pct_b >= 90.0:
                    inferred_rel = "near_identical_url_pool"
                else:
                    inferred_rel = "substantial_shared_upstream_pool"

                empirical_edges.append(
                    {
                        "dataset_a": ds_a,
                        "dataset_b": ds_b,
                        "inferred_relationship": inferred_rel,
                        "canonical_url_overlap": canon_ov,
                        "canonical_pct_of_dataset_a": pct_a,
                        "canonical_pct_of_dataset_b": pct_b,
                        "same_label_canonical_overlap": int(
                            ab.get("same_label_canonical_overlap", 0)
                        ),
                        "conflicting_label_canonical_overlap": int(
                            ab.get("conflicting_label_canonical_overlap", 0)
                        ),
                        "registrable_domain_overlap": dom_ov,
                        "domain_pct_of_dataset_a": dom_pct_a,
                        "domain_pct_of_dataset_b": dom_pct_b,
                    }
                )

    empirical_edges.sort(key=lambda e: -e["canonical_url_overlap"])

    return {
        "schema_version": "1.0",
        "policy": (
            "dataset_source is strictly an auditing and subgroup-evaluation attribute. "
            "It MUST NOT be used as a predictive feature in any URL classifier. "
            "Parent and derivative datasets must not be merged indiscriminately."
        ),
        "documented_lineage_edges": DOCUMENTED_LINEAGE_EDGES,
        "empirically_detected_overlap_edges": empirical_edges,
        "dataset_unique_counts": overlap_report.get("dataset_unique_counts", {}),
    }


def standardize_raw_url_dataset(
    entry: DatasetFileEntry,
    project_root_path: Any,
    chunksize: int = 50_000,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Stream-load a raw-URL CSV file and standardize it with provenance & inert metrics.

    Reads only the URL, label, and optional ``source_dataset`` / timestamp columns
    in memory-efficient chunks so large CSVs never require holding all wide feature
    columns in RAM simultaneously.
    """
    if not entry.has_raw_urls or not entry.url_column:
        raise ValueError(f"Dataset '{entry.dataset_id}' does not contain raw URLs.")

    spec = LABEL_MAP_SPEC[entry.dataset_id]
    file_path = project_root_path / entry.relative_path

    # Read header first to see if source_dataset column exists (e.g. PhiLegit-100K)
    header_cols = pd.read_csv(file_path, nrows=0).columns.tolist()
    needed_cols = [entry.url_column, entry.label_column]
    has_internal_source = "source_dataset" in header_cols
    if has_internal_source:
        needed_cols.append("source_dataset")

    chunks_out: list[pd.DataFrame] = []
    total_legit = 0
    total_phish = 0
    total_unmapped = 0
    unmapped_examples: dict[str, int] = {}
    row_offset = 0

    for chunk in iter_csv_chunks(file_path, chunksize=chunksize, usecols=needed_cols):
        orig_labels, std_labels, lbl_stats = map_labels(chunk, spec)
        total_legit += lbl_stats["mapped_legitimate_0"]
        total_phish += lbl_stats["mapped_phishing_1"]
        total_unmapped += lbl_stats["unmapped_or_missing_rows"]
        for k, v in lbl_stats["unmapped_value_counts"].items():
            unmapped_examples[k] = unmapped_examples.get(k, 0) + v

        parsed_rows = [parse_url_record(u) for u in chunk[entry.url_column].tolist()]
        parsed_df = pd.DataFrame(parsed_rows)

        n = len(chunk)
        record_ids = [f"{entry.dataset_id}:{i}" for i in range(row_offset, row_offset + n)]
        row_offset += n

        parsed_df.insert(0, "dataset_id", entry.dataset_id)
        parsed_df.insert(1, "source_file", entry.relative_path)
        parsed_df.insert(2, "source_version", entry.source_version)
        parsed_df.insert(3, "original_record_id", record_ids)
        parsed_df.insert(4, "original_label", orig_labels.to_numpy())
        parsed_df.insert(5, "standard_label", std_labels.to_numpy())
        parsed_df["collection_timestamp"] = pd.Series([pd.NA] * n, dtype="string")
        parsed_df["source_provenance"] = (
            chunk["source_dataset"].astype("string").to_numpy()
            if has_internal_source
            else entry.source_provenance
        )
        chunks_out.append(parsed_df)

    result = pd.concat(chunks_out, ignore_index=True) if chunks_out else pd.DataFrame()
    # Compact integer / boolean / string dtypes for efficient Parquet storage on a laptop
    if not result.empty:
        result["standard_label"] = pd.Series(result["standard_label"], dtype="Int64")
        result["port"] = pd.Series(result["port"], dtype="Int32")
        for int_col in (
            "url_length",
            "hostname_length",
            "subdomain_count",
            "path_length",
            "path_depth",
            "query_param_count",
            "percent_count",
            "digit_count",
            "special_char_count",
        ):
            result[int_col] = result[int_col].astype("int32")

    label_summary = {
        "dataset_id": entry.dataset_id,
        "label_column": entry.label_column,
        "total_rows": row_offset,
        "mapped_legitimate_0": total_legit,
        "mapped_phishing_1": total_phish,
        "unmapped_or_missing_rows": total_unmapped,
        "unmapped_value_counts": unmapped_examples,
    }
    return result, label_summary
