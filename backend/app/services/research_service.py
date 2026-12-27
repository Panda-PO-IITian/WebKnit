"""Read-only Researcher Dashboard data service over precomputed Blocks 2–5 artifacts.

Design guarantees:
    * Loads only small, validated precomputed JSON and bounded CSV summary artifacts
      already generated in Blocks 2–5.
    * Never loads full Parquet training corpora, never re-executes notebooks, and
      never exposes local filesystem paths to API clients.
    * Caches parsed JSON artifacts in memory when ``settings.research_cache_enabled``
      is True.
    * Surfaces missing or invalid JSON artifacts honestly via explicit
      ``RESEARCH_DATA_UNAVAILABLE`` (HTTP 503) or ``partial`` provenance records —
      never fabricates zero values or placeholder metrics.
"""

from __future__ import annotations

import csv
import json
import logging
import math
import time
from pathlib import Path
from typing import Any

from backend.app.core.config import Settings
from backend.app.core.exceptions import ErrorCode, WebKnitAPIError
from backend.app.schemas.research import (
    ErrorSamplePage,
    ResearchArtifactStatus,
    ResearchClusteringResponse,
    ResearchDatasetResponse,
    ResearchExplainabilityResponse,
    ResearchMetricsResponse,
    ResearchModelsResponse,
    ResearchOverviewResponse,
    ResearchPCAResponse,
    ResearchRegressionResponse,
    ResearchSourceMeta,
)

_logger = logging.getLogger("webknit.research")

_VALID_CLASSIFIER_NAMES = frozenset(
    {"logistic_regression", "decision_tree", "random_forest", "knn", "naive_bayes", "svm"}
)


def _defang_url_for_research_table(raw_url: str) -> str:
    """Defang historical error-sample URLs so dashboard tables cannot accidentally auto-link."""
    text = raw_url.strip()
    if text.lower().startswith("https://"):
        return "hxxps://" + text[8:]
    if text.lower().startswith("http://"):
        return "hxxp://" + text[7:]
    return text


class ResearchService:
    """Cached read-only loader for precomputed WebKnit Blocks 2–5 research outputs."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._json_cache: dict[str, dict[str, Any]] = {}
        self._artifact_paths: dict[str, Path] = self._build_artifact_map()
        self._available_count: int = 0
        self._total_count: int = len(self._artifact_paths)
        self._init_ms: float = 0.0
        self._ready: bool = False

    def _build_artifact_map(self) -> dict[str, Path]:
        manifests = self._settings.resolved_manifests_dir
        metrics = self._settings.resolved_research_metrics_dir
        experiments = self._settings.resolved_research_experiments_dir
        reg_lab = self._settings.resolved_regression_lab_dir
        registry_path = self._settings.resolved_model_registry_path

        return {
            "dataset_catalog": manifests / "dataset_catalog.json",
            "data_quality_summary": manifests / "data_quality_summary.json",
            "source_lineage": manifests / "source_lineage.json",
            "label_mappings": manifests / "label_mappings.json",
            "model_registry": registry_path,
            "model_comparison": metrics / "model_comparison_v1.json",
            "calibration_analysis": metrics / "calibration_analysis_v1.json",
            "threshold_analysis": metrics / "threshold_analysis_v1.json",
            "subgroup_evaluation": metrics / "subgroup_evaluation_v1.json",
            "external_benchmark": metrics / "external_benchmark_v1.json",
            "feature_importance": metrics / "feature_importance_v1.json",
            "error_analysis": metrics / "error_analysis_v1.json",
            "feature_quality_audit": metrics / "feature_quality_audit_v1.json",
            "hyperparameter_tuning": metrics / "hyperparameter_tuning_v1.json",
            "pca_analysis": metrics / "pca_analysis_v1.json",
            "pca_classification_comparison": metrics / "pca_classification_comparison_v1.json",
            "kmeans_results": metrics / "kmeans_results_v1.json",
            "dbscan_results": metrics / "dbscan_results_v1.json",
            "domain_intelligence_audit": metrics / "domain_intelligence_audit_v1.json",
            "regression_results": reg_lab / "regression_results_v1.json",
            "regression_dataset_audit": reg_lab / "regression_dataset_audit_v1.json",
            "champion_test_errors_csv": experiments / "champion_test_errors_v1.csv",
            "champion_val_errors_csv": experiments / "champion_val_errors_v1.csv",
        }

    @property
    def is_ready(self) -> bool:
        return self._ready

    @property
    def available_count(self) -> int:
        return self._available_count

    @property
    def total_count(self) -> int:
        return self._total_count

    @property
    def init_ms(self) -> float:
        return self._init_ms

    def initialize(self) -> bool:
        """Validate availability of core precomputed JSON artifacts and prime memory cache."""
        t0 = time.perf_counter()
        self._json_cache.clear()
        available = 0
        core_json_ids = [
            "dataset_catalog",
            "model_registry",
            "model_comparison",
            "pca_analysis",
            "kmeans_results",
            "dbscan_results",
            "regression_results",
        ]
        core_ok = True

        for artifact_id, path in self._artifact_paths.items():
            if artifact_id.endswith("_csv"):
                if path.exists():
                    available += 1
                continue
            data, _meta = self._load_json(artifact_id)
            if data is not None:
                available += 1
            elif artifact_id in core_json_ids:
                core_ok = False

        self._available_count = available
        self._ready = core_ok
        self._init_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        _logger.info(
            "research_service_init ready=%s available=%d/%d init_ms=%.2f",
            self._ready,
            self._available_count,
            self._total_count,
            self._init_ms,
        )
        return self._ready

    def _load_json(self, artifact_id: str) -> tuple[dict[str, Any] | None, ResearchSourceMeta]:
        path = self._artifact_paths.get(artifact_id)
        if path is None or not path.exists():
            return (
                None,
                ResearchSourceMeta(
                    artifact_id=artifact_id,
                    status=ResearchArtifactStatus.UNAVAILABLE,
                    note="Precomputed research artifact file is missing.",
                ),
            )

        if self._settings.research_cache_enabled and artifact_id in self._json_cache:
            cached = self._json_cache[artifact_id]
            return (
                cached,
                ResearchSourceMeta(
                    artifact_id=artifact_id,
                    status=ResearchArtifactStatus.AVAILABLE,
                    schema_version=str(cached.get("schema_version"))
                    if cached.get("schema_version") is not None
                    else None,
                    generated_at_utc=str(cached.get("generated_at_utc"))
                    if cached.get("generated_at_utc") is not None
                    else None,
                ),
            )

        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Research JSON root must be an object.")
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            _logger.warning("research_artifact_invalid artifact=%s exc=%s", artifact_id, type(exc).__name__)
            return (
                None,
                ResearchSourceMeta(
                    artifact_id=artifact_id,
                    status=ResearchArtifactStatus.UNAVAILABLE,
                    note="Precomputed research artifact failed JSON validation.",
                ),
            )

        if self._settings.research_cache_enabled:
            self._json_cache[artifact_id] = parsed

        return (
            parsed,
            ResearchSourceMeta(
                artifact_id=artifact_id,
                status=ResearchArtifactStatus.AVAILABLE,
                schema_version=str(parsed.get("schema_version"))
                if parsed.get("schema_version") is not None
                else None,
                generated_at_utc=str(parsed.get("generated_at_utc"))
                if parsed.get("generated_at_utc") is not None
                else None,
            ),
        )

    @staticmethod
    def _ensure_required_available(
        loaded: dict[str, dict[str, Any] | None],
        required_ids: list[str],
        sources: list[ResearchSourceMeta],
        endpoint_label: str,
    ) -> ResearchArtifactStatus:
        missing_required = [aid for aid in required_ids if loaded.get(aid) is None]
        if missing_required:
            raise WebKnitAPIError(
                ErrorCode.RESEARCH_DATA_UNAVAILABLE,
                f"Required precomputed research artifact(s) for {endpoint_label} are unavailable.",
                status_code=503,
                details={
                    "status": str(ResearchArtifactStatus.UNAVAILABLE),
                    "unavailable_artifacts": missing_required,
                },
            )
        any_missing = any(src.status != ResearchArtifactStatus.AVAILABLE for src in sources)
        return ResearchArtifactStatus.PARTIAL if any_missing else ResearchArtifactStatus.AVAILABLE

    def get_overview(self) -> ResearchOverviewResponse:
        ids = ["dataset_catalog", "model_registry", "model_comparison", "domain_intelligence_audit"]
        loaded: dict[str, dict[str, Any] | None] = {}
        sources: list[ResearchSourceMeta] = []
        for aid in ids:
            data, meta = self._load_json(aid)
            loaded[aid] = data
            sources.append(meta)

        status_val = self._ensure_required_available(
            loaded, ["dataset_catalog", "model_registry"], sources, "research overview"
        )
        catalog = loaded["dataset_catalog"] or {}
        registry = loaded["model_registry"] or {}
        comparison = loaded["model_comparison"] or {}
        domain_audit = loaded["domain_intelligence_audit"] or {}
        reg_stats = domain_audit.get("registry_stats", {})

        rf_entry = (registry.get("models") or {}).get("random_forest", {})
        ext_rf = ((comparison.get("external_benchmark_url_phish_v2") or {}).get("models") or {}).get(
            "random_forest", {}
        )
        sel = registry.get("selection_decision") or {}

        return ResearchOverviewResponse(
            status=status_val,
            corpus_version=registry.get("corpus_version"),
            feature_schema_version=registry.get("feature_schema_version"),
            feature_count=36 if registry.get("feature_schema_version") == "url_features_v1" else None,
            split_id=registry.get("split_id"),
            provisional_production_candidate=sel.get("provisional_production_candidate"),
            total_audited_dataset_tables=catalog.get("total_dataset_tables"),
            total_trained_classifiers=len(registry.get("models") or {}),
            verified_brand_count=reg_stats.get("active_verified_organizations"),
            verified_official_domain_count=reg_stats.get("verified_official_domains"),
            shared_hosting_provider_count=reg_stats.get("verified_shared_hosting_providers"),
            key_findings={
                "provisional_champion_test_f1": rf_entry.get("test_f1"),
                "provisional_champion_test_pr_auc": rf_entry.get("test_pr_auc"),
                "provisional_champion_locked_threshold": rf_entry.get("selected_operating_threshold"),
                "provisional_champion_external_fpr": ext_rf.get("false_positive_rate"),
                "provisional_champion_external_recall": ext_rf.get("recall"),
                "domain_intelligence_false_positive_rate_pct": (
                    domain_audit.get("false_positive_battery") or {}
                ).get("false_positive_rate_pct"),
            },
            sources=sources,
        )

    def get_dataset_summary(self) -> ResearchDatasetResponse:
        ids = ["dataset_catalog", "data_quality_summary", "source_lineage"]
        loaded: dict[str, dict[str, Any] | None] = {}
        sources: list[ResearchSourceMeta] = []
        for aid in ids:
            data, meta = self._load_json(aid)
            loaded[aid] = data
            sources.append(meta)

        status_val = self._ensure_required_available(
            loaded, ["dataset_catalog"], sources, "dataset summary"
        )
        catalog = loaded["dataset_catalog"] or {}
        quality = loaded["data_quality_summary"] or {}
        lineage = loaded["source_lineage"] or {}

        # Sanitize per-dataset entries (omit local relative_path for clean public presentation)
        public_datasets = []
        for entry in catalog.get("datasets", []):
            safe = {k: v for k, v in entry.items() if k != "relative_path"}
            public_datasets.append(safe)

        return ResearchDatasetResponse(
            status=status_val,
            total_dataset_tables=catalog.get("total_dataset_tables"),
            psl_provenance=catalog.get("psl_domain_extraction_provenance", {}),
            datasets=public_datasets,
            quality_audit={
                "per_dataset_audit": quality.get("per_dataset_audit", {}),
                "label_conflict_summary": quality.get("label_conflict_summary", {}),
                "preliminary_grouped_split_feasibility": quality.get(
                    "preliminary_grouped_split_feasibility", {}
                ),
            }
            if quality
            else {},
            lineage_summary={
                "policy": lineage.get("policy"),
                "documented_lineage_edges": lineage.get("documented_lineage_edges", []),
                "empirically_detected_overlap_edges": lineage.get(
                    "empirically_detected_overlap_edges", []
                ),
                "dataset_unique_counts": lineage.get("dataset_unique_counts", {}),
            }
            if lineage
            else {},
            sources=sources,
        )

    def get_models_comparison(self) -> ResearchModelsResponse:
        ids = ["model_comparison", "hyperparameter_tuning"]
        loaded: dict[str, dict[str, Any] | None] = {}
        sources: list[ResearchSourceMeta] = []
        for aid in ids:
            data, meta = self._load_json(aid)
            loaded[aid] = data
            sources.append(meta)

        status_val = self._ensure_required_available(
            loaded, ["model_comparison"], sources, "six-model comparison"
        )
        comp = loaded["model_comparison"] or {}
        tuning = loaded["hyperparameter_tuning"] or {}

        return ResearchModelsResponse(
            status=status_val,
            corpus_version=comp.get("corpus_version"),
            feature_schema_version=comp.get("feature_schema_version"),
            split_id=comp.get("split_id"),
            selection_decision=comp.get("selection_decision", {}),
            baselines_validation=comp.get("baselines_validation", {}),
            baselines_test=comp.get("baselines_test", {}),
            models_validation=comp.get("models_validation", {}),
            models_test=comp.get("models_test", {}),
            external_benchmark_url_phish_v2=comp.get("external_benchmark_url_phish_v2", {}),
            hyperparameter_tuning=tuning.get("models", {}) if tuning else {},
            sources=sources,
        )

    def get_metrics(self, model_filter: str | None = None) -> ResearchMetricsResponse:
        clean_filter: str | None = None
        if model_filter is not None and model_filter.strip():
            clean_filter = model_filter.strip().lower()
            if clean_filter not in _VALID_CLASSIFIER_NAMES:
                raise WebKnitAPIError(
                    ErrorCode.INVALID_REQUEST,
                    f"Unsupported model filter '{clean_filter}'. Allowed values: {sorted(_VALID_CLASSIFIER_NAMES)}.",
                    status_code=400,
                )

        ids = [
            "calibration_analysis",
            "threshold_analysis",
            "subgroup_evaluation",
            "external_benchmark",
        ]
        loaded: dict[str, dict[str, Any] | None] = {}
        sources: list[ResearchSourceMeta] = []
        for aid in ids:
            data, meta = self._load_json(aid)
            loaded[aid] = data
            sources.append(meta)

        status_val = self._ensure_required_available(
            loaded, ["calibration_analysis", "threshold_analysis"], sources, "evaluation metrics"
        )

        cal = loaded["calibration_analysis"] or {}
        thr = loaded["threshold_analysis"] or {}
        sub = loaded["subgroup_evaluation"] or {}
        ext = loaded["external_benchmark"] or {}

        if clean_filter:
            cal_out = {
                "validation": {clean_filter: (cal.get("validation") or {}).get(clean_filter)},
                "test": {clean_filter: (cal.get("test") or {}).get(clean_filter)},
            }
            thr_out = {clean_filter: (thr.get("models") or {}).get(clean_filter)}
            sub_out = {
                "all_models_test": {
                    clean_filter: (sub.get("all_models_test") or {}).get(clean_filter)
                }
            }
            ext_out = {
                "dataset_summary": ext.get("dataset_summary", {}),
                "models": {clean_filter: (ext.get("models") or {}).get(clean_filter)},
            }
        else:
            cal_out = {"validation": cal.get("validation", {}), "test": cal.get("test", {})}
            thr_out = thr.get("models", {})
            sub_out = {
                "champion_validation": sub.get("champion_validation", {}),
                "all_models_test": sub.get("all_models_test", {}),
            }
            ext_out = ext

        return ResearchMetricsResponse(
            status=status_val,
            selected_model_filter=clean_filter,
            calibration=cal_out,
            threshold_analysis=thr_out,
            subgroup_evaluation=sub_out,
            external_benchmark=ext_out,
            sources=sources,
        )

    def get_pca(self) -> ResearchPCAResponse:
        ids = ["pca_analysis", "pca_classification_comparison"]
        loaded: dict[str, dict[str, Any] | None] = {}
        sources: list[ResearchSourceMeta] = []
        for aid in ids:
            data, meta = self._load_json(aid)
            loaded[aid] = data
            sources.append(meta)

        status_val = self._ensure_required_available(
            loaded, ["pca_analysis"], sources, "PCA research"
        )
        return ResearchPCAResponse(
            status=status_val,
            pca_analysis=loaded["pca_analysis"] or {},
            pca_classification_comparison=loaded["pca_classification_comparison"] or {},
            sources=sources,
        )

    def get_clustering(self) -> ResearchClusteringResponse:
        ids = ["kmeans_results", "dbscan_results"]
        loaded: dict[str, dict[str, Any] | None] = {}
        sources: list[ResearchSourceMeta] = []
        for aid in ids:
            data, meta = self._load_json(aid)
            loaded[aid] = data
            sources.append(meta)

        status_val = self._ensure_required_available(
            loaded, ["kmeans_results", "dbscan_results"], sources, "clustering research"
        )
        return ResearchClusteringResponse(
            status=status_val,
            kmeans=loaded["kmeans_results"] or {},
            dbscan=loaded["dbscan_results"] or {},
            sources=sources,
        )

    def get_regression(self) -> ResearchRegressionResponse:
        ids = ["regression_dataset_audit", "regression_results"]
        loaded: dict[str, dict[str, Any] | None] = {}
        sources: list[ResearchSourceMeta] = []
        for aid in ids:
            data, meta = self._load_json(aid)
            loaded[aid] = data
            sources.append(meta)

        status_val = self._ensure_required_available(
            loaded, ["regression_results"], sources, "supplementary regression research"
        )
        return ResearchRegressionResponse(
            status=status_val,
            dataset_audit=loaded["regression_dataset_audit"] or {},
            regression_results=loaded["regression_results"] or {},
            sources=sources,
        )

    def _load_bounded_error_samples(
        self,
        *,
        split: str,
        error_type: str | None,
        page: int,
        page_size: int,
    ) -> tuple[ErrorSamplePage | None, ResearchSourceMeta]:
        artifact_id = "champion_test_errors_csv" if split == "test" else "champion_val_errors_csv"
        path = self._artifact_paths.get(artifact_id)
        if path is None or not path.exists():
            return (
                None,
                ResearchSourceMeta(
                    artifact_id=artifact_id,
                    status=ResearchArtifactStatus.UNAVAILABLE,
                    note="Precomputed champion error CSV file is missing.",
                ),
            )

        rows: list[dict[str, Any]] = []
        try:
            with path.open("r", encoding="utf-8", newline="") as handle:
                reader = csv.DictReader(handle)
                for row in reader:
                    row_err = str(row.get("error_type", "")).strip().lower()
                    if error_type and row_err != error_type:
                        continue
                    rows.append(
                        {
                            "dataset_id": row.get("dataset_id"),
                            "registrable_domain": row.get("registrable_domain"),
                            "defanged_url": _defang_url_for_research_table(
                                str(row.get("original_url", ""))
                            )[:160],
                            "standard_label": int(row["standard_label"])
                            if row.get("standard_label") not in (None, "")
                            else None,
                            "predicted_label": int(row["predicted_label"])
                            if row.get("predicted_label") not in (None, "")
                            else None,
                            "raw_score": round(float(row["raw_score"]), 6)
                            if row.get("raw_score") not in (None, "")
                            else None,
                            "error_type": row.get("error_type"),
                        }
                    )
        except (OSError, ValueError, csv.Error) as exc:
            _logger.warning("error_sample_csv_read_failed split=%s exc=%s", split, type(exc).__name__)
            return (
                None,
                ResearchSourceMeta(
                    artifact_id=artifact_id,
                    status=ResearchArtifactStatus.UNAVAILABLE,
                    note="Error sample CSV failed parsing.",
                ),
            )

        total_rows = len(rows)
        total_pages = max(1, math.ceil(total_rows / page_size)) if total_rows > 0 else 0
        start = (page - 1) * page_size
        page_items = rows[start : start + page_size]

        return (
            ErrorSamplePage(
                split=split,
                error_type_filter=error_type,
                total_rows=total_rows,
                page=page,
                page_size=page_size,
                total_pages=total_pages,
                items=page_items,
            ),
            ResearchSourceMeta(
                artifact_id=artifact_id,
                status=ResearchArtifactStatus.AVAILABLE,
                note=f"Bounded paginated sample ({len(page_items)} of {total_rows} historical rows; URLs defanged).",
            ),
        )

    def get_explainability(
        self,
        *,
        split: str = "test",
        error_type: str | None = None,
        page: int = 1,
        page_size: int = 10,
    ) -> ResearchExplainabilityResponse:
        norm_split = split.strip().lower()
        if norm_split not in {"test", "validation"}:
            raise WebKnitAPIError(
                ErrorCode.INVALID_REQUEST,
                "Query parameter 'split' must be 'test' or 'validation'.",
                status_code=400,
            )
        norm_err: str | None = None
        if error_type is not None and error_type.strip():
            norm_err = error_type.strip().lower()
            if norm_err not in {"fp", "fn", "false_positive", "false_negative"}:
                raise WebKnitAPIError(
                    ErrorCode.INVALID_REQUEST,
                    "Query parameter 'error_type' must be 'fp', 'fn', 'false_positive', or 'false_negative'.",
                    status_code=400,
                )

        ids = ["feature_importance", "error_analysis", "feature_quality_audit"]
        loaded: dict[str, dict[str, Any] | None] = {}
        sources: list[ResearchSourceMeta] = []
        for aid in ids:
            data, meta = self._load_json(aid)
            loaded[aid] = data
            sources.append(meta)

        sample_page, csv_meta = self._load_bounded_error_samples(
            split=norm_split,
            error_type=norm_err,
            page=page,
            page_size=page_size,
        )
        sources.append(csv_meta)

        status_val = self._ensure_required_available(
            loaded, ["feature_importance", "error_analysis"], sources, "explainability research"
        )

        fqa = loaded["feature_quality_audit"] or {}
        compact_fqa = (
            {
                "feature_schema_version": fqa.get("feature_schema_version"),
                "rows_audited": fqa.get("rows_audited"),
                "feature_count": fqa.get("feature_count"),
                "constant_features": fqa.get("constant_features", []),
                "near_constant_features": fqa.get("near_constant_features", []),
                "high_correlation_pairs": fqa.get("high_correlation_pairs", []),
                "excluded_candidate_is_https_audit": fqa.get("excluded_candidate_is_https_audit"),
            }
            if fqa
            else {}
        )

        return ResearchExplainabilityResponse(
            status=status_val,
            feature_importance=loaded["feature_importance"] or {},
            feature_quality_summary=compact_fqa,
            error_analysis=loaded["error_analysis"] or {},
            error_samples=sample_page,
            sources=sources,
        )
