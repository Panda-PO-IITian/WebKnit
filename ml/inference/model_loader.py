"""Safe local model artifact loader with SHA-256 integrity and metadata validation."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib

from ml.data.data_validation import compute_file_sha256
from ml.data.loading import PROJECT_ROOT
from ml.features.feature_schema import FEATURE_NAMES, FEATURE_SCHEMA_VERSION

ARTIFACTS_DIR = PROJECT_ROOT / "artifacts"
MODELS_DIR = ARTIFACTS_DIR / "models"
METADATA_DIR = ARTIFACTS_DIR / "model_metadata"
MODEL_REGISTRY_PATH = METADATA_DIR / "model_registry.json"

REQUIRED_METADATA_FIELDS: tuple[str, ...] = (
    "model_name",
    "model_version",
    "role",
    "training_dataset_id",
    "dataset_manifest_version",
    "feature_schema_version",
    "feature_names",
    "training_split_id",
    "hyperparameters",
    "preprocessing_steps",
    "positive_class_definition",
    "training_date_utc",
    "environment",
    "random_seed",
    "selected_operating_threshold",
    "score_type",
    "validation_metrics",
    "test_metrics",
    "known_limitations",
    "artifact_relative_path",
    "artifact_sha256",
)


@dataclass(frozen=True)
class LoadedModelArtifact:
    """Verified fitted pipeline paired with its validated metadata."""

    model_name: str
    pipeline: Any
    metadata: dict[str, Any]
    threshold: float
    score_type: str


def validate_model_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    """Validate that a model metadata dict contains all required Block 3 fields."""
    missing = [k for k in REQUIRED_METADATA_FIELDS if k not in metadata]
    schema_ok = metadata.get("feature_schema_version") == FEATURE_SCHEMA_VERSION
    names_ok = list(metadata.get("feature_names") or []) == list(FEATURE_NAMES)
    pos_ok = metadata.get("positive_class_definition") == "1 = phishing (0 = legitimate / benign)"
    valid = not missing and schema_ok and names_ok and pos_ok
    return {
        "valid": valid,
        "missing_fields": missing,
        "feature_schema_matches": schema_ok,
        "feature_names_match": names_ok,
        "positive_class_matches": pos_ok,
    }


def load_model_registry(registry_path: Path | None = None) -> dict[str, Any]:
    """Load the repository model registry distinguishing provisional champion vs experimental models."""
    path = registry_path or MODEL_REGISTRY_PATH
    if not path.exists():
        raise FileNotFoundError(f"Model registry not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def load_model_artifact(
    model_name: str,
    verify_sha256: bool = True,
    project_root: Path | None = None,
) -> LoadedModelArtifact:
    """Load a locally saved WebKnit model artifact after verifying metadata and SHA-256 hash.

    Restricts loading strictly to known repository paths inside ``artifacts/``
    (never supports arbitrary user-uploaded pickle/joblib files).
    """
    root = (project_root or PROJECT_ROOT).resolve()
    meta_path = root / "artifacts" / "model_metadata" / f"{model_name}_metadata.json"
    if not meta_path.exists():
        raise FileNotFoundError(f"Model metadata not found: {meta_path}")

    metadata = json.loads(meta_path.read_text(encoding="utf-8"))
    val_res = validate_model_metadata(metadata)
    if not val_res["valid"]:
        raise ValueError(f"Invalid model metadata for '{model_name}': {val_res}")

    artifact_path = (root / metadata["artifact_relative_path"]).resolve()
    models_root = (root / "artifacts" / "models").resolve()
    if not str(artifact_path).startswith(str(models_root)):
        raise ValueError(f"Artifact path escapes artifacts/models/: {artifact_path}")
    if not artifact_path.exists():
        raise FileNotFoundError(f"Model binary missing: {artifact_path}")

    if verify_sha256:
        actual_sha = compute_file_sha256(artifact_path)
        if actual_sha.lower() != str(metadata["artifact_sha256"]).lower():
            raise ValueError(
                f"SHA-256 mismatch for {artifact_path.name}: "
                f"expected {metadata['artifact_sha256']}, got {actual_sha}"
            )

    pipeline = joblib.load(artifact_path)
    return LoadedModelArtifact(
        model_name=model_name,
        pipeline=pipeline,
        metadata=metadata,
        threshold=float(metadata["selected_operating_threshold"]),
        score_type=str(metadata["score_type"]),
    )
