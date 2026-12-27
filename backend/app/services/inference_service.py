"""Single-load, SHA-256-verified ML inference service wrapping Block 3 pipelines.

Governance & integrity guarantees:
    * Loads ONLY the locked provisional production candidate (``random_forest``)
      once during FastAPI lifespan startup.
    * Verifies the model binary's SHA-256 against BOTH ``model_registry.json``
      and ``random_forest_metadata.json`` plus exact ``url_features_v1`` schema
      compatibility (36 ordered features, positive class 1 = phishing).
    * Never retrains at startup, never reloads per request, never accepts
      client-supplied artifact paths, and never silently falls back to any
      experimental classifier (Logistic Regression, KNN, Naive Bayes, etc.).
    * Preserves ``benchmark_relative_uncalibrated_model_score`` semantics and
      explicitly retains the provisional 30.35% external benchmark FPR limitation.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

from backend.app.core.config import PROJECT_ROOT, Settings
from backend.app.core.exceptions import ErrorCode
from backend.app.schemas.common import ComponentStatus
from backend.app.schemas.models import CurrentModelResponse, MetricSnapshot
from backend.app.schemas.scan import SCORE_SEMANTICS_UNCALIBRATED, ModelEvidenceResponse
from ml.data.data_validation import compute_file_sha256
from ml.features.feature_schema import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from ml.features.feature_validation import FeatureValidationError, validate_feature_dataframe
from ml.features.url_extractor import extract_features_dataframe
from ml.inference.model_loader import (
    LoadedModelArtifact,
    load_model_artifact,
    load_model_registry,
    validate_model_metadata,
)
from ml.inference.prediction import predict_url

_logger = logging.getLogger("webknit.inference")

_PROVISIONAL_NOTICE = (
    "Provisional research production candidate trained on webknit_url_corpus_v1 (34.61% phishing "
    "prevalence). On the unseen-domain external URL-Phish V2 benchmark (n=88,840), this classifier "
    "retained 95.51% recall but exhibited a 30.35% false-positive rate due to bare-apex distribution "
    "shift. It is NOT a fully validated real-world phishing detector; outputs are uncalibrated "
    "benchmark-relative scores and do not constitute a final application verdict."
)


class InferenceService:
    """Thread-safe, read-only offline inference wrapper for the provisional Random Forest."""

    def __init__(self, settings: Settings, project_root: Path | None = None) -> None:
        self._settings = settings
        self._project_root = (project_root or PROJECT_ROOT).resolve()
        self._artifact: LoadedModelArtifact | None = None
        self._registry_entry: dict[str, Any] | None = None
        self._ready: bool = False
        self._integrity_status: str = "not_initialized"
        self._error_code: ErrorCode | None = ErrorCode.MODEL_UNAVAILABLE
        self._error_message: str | None = "Inference service has not been initialized."
        self._load_count: int = 0
        self._load_ms: float = 0.0

    @property
    def is_ready(self) -> bool:
        return self._ready and self._artifact is not None

    @property
    def integrity_status(self) -> str:
        return self._integrity_status

    @property
    def error_code(self) -> ErrorCode | None:
        return self._error_code

    @property
    def error_message(self) -> str | None:
        return self._error_message

    @property
    def load_count(self) -> int:
        return self._load_count

    @property
    def load_ms(self) -> float:
        return self._load_ms

    @property
    def model_version(self) -> str | None:
        if self._artifact is not None:
            return str(self._artifact.metadata.get("model_version"))
        if self._registry_entry is not None:
            return str(self._registry_entry.get("model_version"))
        return None

    def initialize(self) -> bool:
        """Load and verify the provisional Random Forest once at application startup."""
        t0 = time.perf_counter()
        self._artifact = None
        self._registry_entry = None
        self._ready = False

        model_name = self._settings.model_name
        registry_path = self._settings.resolved_model_registry_path
        artifact_path = self._settings.resolved_model_artifact_path

        try:
            if not registry_path.exists():
                raise FileNotFoundError("Model registry file is missing.")
            registry = load_model_registry(registry_path)

            if registry.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
                self._integrity_status = "schema_mismatch"
                self._error_code = ErrorCode.MODEL_INTEGRITY_ERROR
                self._error_message = (
                    f"Model registry feature schema mismatch: expected '{FEATURE_SCHEMA_VERSION}'."
                )
                return False

            models_map = registry.get("models", {})
            if model_name not in models_map:
                self._integrity_status = "missing"
                self._error_code = ErrorCode.MODEL_UNAVAILABLE
                self._error_message = f"Configured model '{model_name}' not found in model registry."
                return False

            reg_entry = models_map[model_name]
            self._registry_entry = reg_entry
            if reg_entry.get("role") != "provisional_production_candidate":
                self._integrity_status = "role_mismatch"
                self._error_code = ErrorCode.MODEL_INTEGRITY_ERROR
                self._error_message = (
                    f"Model '{model_name}' is not designated as provisional_production_candidate."
                )
                return False

            if not artifact_path.exists():
                self._integrity_status = "missing"
                self._error_code = ErrorCode.MODEL_UNAVAILABLE
                self._error_message = "Provisional production model artifact file is missing."
                return False

            # Verify SHA-256 directly against model_registry.json first
            expected_reg_sha = str(reg_entry.get("artifact_sha256", "")).lower()
            actual_sha = compute_file_sha256(artifact_path).lower()
            if not expected_reg_sha or actual_sha != expected_reg_sha:
                self._integrity_status = "sha256_mismatch"
                self._error_code = ErrorCode.MODEL_INTEGRITY_ERROR
                self._error_message = "Model artifact SHA-256 verification failed against registry."
                return False

            # Validate metadata & load via canonical Block 3 loader (with verify_sha256=True)
            artifact = load_model_artifact(
                model_name=model_name,
                verify_sha256=True,
                project_root=self._project_root,
            )
            meta_check = validate_model_metadata(artifact.metadata)
            if not meta_check["valid"]:
                self._integrity_status = "schema_mismatch"
                self._error_code = ErrorCode.MODEL_INTEGRITY_ERROR
                self._error_message = "Model metadata failed schema compatibility validation."
                return False

            self._artifact = artifact
            self._ready = True
            self._integrity_status = "verified"
            self._error_code = None
            self._error_message = None
            self._load_count += 1
            self._load_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            _logger.info(
                "model_loaded model=%s version=%s schema=%s threshold=%.4f load_ms=%.2f",
                artifact.model_name,
                artifact.metadata["model_version"],
                artifact.metadata["feature_schema_version"],
                artifact.threshold,
                self._load_ms,
            )
            return True

        except FileNotFoundError as exc:
            self._integrity_status = "missing"
            self._error_code = ErrorCode.MODEL_UNAVAILABLE
            self._error_message = "Required model artifact or metadata file is unavailable."
            _logger.error("model_init_missing exc=%s", type(exc).__name__)
        except ValueError as exc:
            msg = str(exc).lower()
            self._integrity_status = "sha256_mismatch" if "sha-256" in msg else "schema_mismatch"
            self._error_code = ErrorCode.MODEL_INTEGRITY_ERROR
            self._error_message = "Model artifact failed integrity or schema compatibility checks."
            _logger.error("model_init_integrity_error exc=%s", type(exc).__name__)
        except (OSError, json.JSONDecodeError, Exception) as exc:
            self._integrity_status = "load_error"
            self._error_code = ErrorCode.MODEL_UNAVAILABLE
            self._error_message = "Model artifact could not be loaded safely."
            _logger.exception("model_init_error exc=%s", type(exc).__name__)

        self._load_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return False

    def _build_limitations(self) -> list[str]:
        limitations: list[str] = []
        if self._artifact is not None:
            limitations.extend(str(item) for item in self._artifact.metadata.get("known_limitations", []))
            ext = self._artifact.metadata.get("external_unseen_benchmark_url_phish_v2") or {}
            ext_fpr = ext.get("false_positive_rate")
            if isinstance(ext_fpr, (int, float)):
                limitations.append(
                    f"External unseen-domain benchmark (URL-Phish V2) false-positive rate was "
                    f"{ext_fpr * 100.0:.2f}% (recall {float(ext.get('recall', 0.0)) * 100.0:.2f}%); "
                    "not a fully validated real-world phishing detector."
                )
        else:
            limitations.append(
                "Provisional Random Forest external unseen-domain benchmark FPR was 30.35%; "
                "model is currently unavailable."
            )
        return limitations

    def predict_single(self, raw_url: str) -> ModelEvidenceResponse:
        """Run offline feature validation and Random Forest inference for one URL."""
        if not self.is_ready or self._artifact is None:
            return ModelEvidenceResponse(
                status=ComponentStatus.UNAVAILABLE,
                model_name=self._settings.model_name,
                model_version=self.model_version,
                feature_schema_version=FEATURE_SCHEMA_VERSION,
                feature_count=len(FEATURE_NAMES),
                score_semantics=SCORE_SEMANTICS_UNCALIBRATED,
                calibrated_probability=False,
                artifact_integrity_verified=False,
                error_code=str(self._error_code or ErrorCode.MODEL_UNAVAILABLE),
                error_message=self._error_message
                or "Provisional ML model is currently unavailable.",
                limitations=self._build_limitations(),
            )

        t0 = time.perf_counter()
        try:
            # Reuse canonical Block 3 feature extractor and strict 36-feature validator
            features_df = extract_features_dataframe([raw_url])
            validate_feature_dataframe(features_df, raise_on_error=True)
        except (FeatureValidationError, ValueError) as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            _logger.warning("feature_validation_failed exc=%s", type(exc).__name__)
            return ModelEvidenceResponse(
                status=ComponentStatus.ERROR,
                model_name=self._artifact.model_name,
                model_version=str(self._artifact.metadata["model_version"]),
                feature_schema_version=FEATURE_SCHEMA_VERSION,
                feature_count=len(FEATURE_NAMES),
                operating_threshold=self._artifact.threshold,
                artifact_integrity_verified=True,
                latency_ms=latency_ms,
                error_code=str(ErrorCode.FEATURE_EXTRACTION_ERROR),
                error_message="Extracted URL feature vector failed url_features_v1 validation.",
                limitations=self._build_limitations(),
            )

        try:
            # Delegate prediction to canonical Block 3 ml/inference/prediction.py
            raw_pred = predict_url(raw_url, self._artifact)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

            # Map ml/inference/prediction.py fields cleanly to Block 6 contract:
            # predicted_class: 0 = legitimate / benign, 1 = phishing
            # predicted_label: "legitimate" | "phishing"
            predicted_class_int = int(raw_pred["predicted_label"])
            predicted_label_str = str(raw_pred["predicted_class"])

            return ModelEvidenceResponse(
                status=ComponentStatus.SUCCESS,
                model_name=str(raw_pred["model_name"]),
                model_version=str(raw_pred["model_version"]),
                feature_schema_version=str(raw_pred["feature_schema_version"]),
                feature_count=len(FEATURE_NAMES),
                predicted_class=predicted_class_int,
                predicted_label=predicted_label_str,
                raw_score=float(raw_pred["raw_score"]),
                score_semantics=SCORE_SEMANTICS_UNCALIBRATED,
                calibrated_probability=False,
                operating_threshold=float(raw_pred["operating_threshold"]),
                artifact_integrity_verified=True,
                latency_ms=latency_ms,
                limitations=self._build_limitations(),
            )
        except Exception as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            _logger.exception("ml_inference_runtime_error exc=%s", type(exc).__name__)
            return ModelEvidenceResponse(
                status=ComponentStatus.ERROR,
                model_name=self._artifact.model_name,
                model_version=str(self._artifact.metadata["model_version"]),
                feature_schema_version=FEATURE_SCHEMA_VERSION,
                feature_count=len(FEATURE_NAMES),
                operating_threshold=self._artifact.threshold,
                artifact_integrity_verified=True,
                latency_ms=latency_ms,
                error_code=str(ErrorCode.INTERNAL_SERVER_ERROR),
                error_message="Model inference failed during offline evaluation.",
                limitations=self._build_limitations(),
            )

    @staticmethod
    def _extract_metric_snapshot(block: dict[str, Any] | None) -> MetricSnapshot | None:
        if not block:
            return None
        return MetricSnapshot(
            support_total=int(block["support_total"]),
            accuracy=float(block["accuracy"]),
            precision=float(block["precision"]),
            recall=float(block["recall"]),
            f1_score=float(block["f1_score"]),
            specificity=float(block["specificity"]),
            false_positive_rate=float(block["false_positive_rate"]),
            roc_auc=float(block["roc_auc"]),
            pr_auc=float(block["pr_auc"]),
        )

    def get_current_model_metadata(self) -> CurrentModelResponse:
        """Return safe public metadata for ``GET /api/v1/models/current`` without local paths."""
        if not self.is_ready or self._artifact is None:
            status_val = (
                "integrity_error"
                if self._error_code == ErrorCode.MODEL_INTEGRITY_ERROR
                else "unavailable"
            )
            return CurrentModelResponse(
                status=status_val,
                model_name=self._settings.model_name,
                model_version=self.model_version,
                artifact_integrity_status=self._integrity_status,
                feature_schema_version=FEATURE_SCHEMA_VERSION,
                feature_count=len(FEATURE_NAMES),
                calibrated_probability=False,
                known_limitations=self._build_limitations(),
                provisional_notice=_PROVISIONAL_NOTICE,
            )

        meta = self._artifact.metadata
        sha_full = str(meta.get("artifact_sha256", ""))
        return CurrentModelResponse(
            status="ready",
            model_name=self._artifact.model_name,
            model_version=str(meta["model_version"]),
            role=str(meta["role"]),
            artifact_integrity_status=self._integrity_status,
            artifact_sha256_prefix=sha_full[:16] if sha_full else None,
            feature_schema_version=str(meta["feature_schema_version"]),
            feature_count=len(meta.get("feature_names", FEATURE_NAMES)),
            training_dataset_id=str(meta["training_dataset_id"]),
            training_split_id=str(meta["training_split_id"]),
            positive_class_definition=str(meta["positive_class_definition"]),
            operating_threshold=float(meta["selected_operating_threshold"]),
            score_type=str(meta["score_type"]),
            score_semantics=SCORE_SEMANTICS_UNCALIBRATED,
            calibrated_probability=False,
            training_date_utc=str(meta["training_date_utc"]),
            validation_summary=self._extract_metric_snapshot(meta.get("validation_metrics")),
            test_summary=self._extract_metric_snapshot(meta.get("test_metrics")),
            external_benchmark_summary=self._extract_metric_snapshot(
                meta.get("external_unseen_benchmark_url_phish_v2")
            ),
            known_limitations=self._build_limitations(),
            provisional_notice=_PROVISIONAL_NOTICE,
        )
