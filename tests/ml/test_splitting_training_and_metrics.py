"""Automated ML tests for domain-grouped splitting, metrics, thresholds, training, and artifacts."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest

from ml.data.data_validation import compute_file_sha256
from ml.data.url_normalization import normalize_url
from ml.evaluation.calibration_analysis import evaluate_calibration
from ml.evaluation.classification_metrics import (
    compute_binary_classification_metrics,
    get_positive_scores,
)
from ml.evaluation.threshold_analysis import select_operating_threshold, sweep_thresholds
from ml.features.feature_schema import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from ml.features.url_extractor import extract_features_dataframe
from ml.inference.model_loader import (
    METADATA_DIR,
    MODEL_REGISTRY_PATH,
    LoadedModelArtifact,
    load_model_artifact,
    load_model_registry,
    validate_model_metadata,
)
from ml.inference.prediction import predict_url, predict_urls_batch
from ml.preprocessing.pipelines import MODEL_NAMES, build_model_pipeline
from ml.training.split_manager import (
    SPLIT_MANIFEST_PARQUET,
    SPLIT_SUMMARY_JSON,
    assign_domain_stratified_splits,
    verify_split_integrity,
)


@pytest.mark.ml
def test_domain_stratified_splitter_enforces_zero_leakage() -> None:
    rows = []
    for i in range(60):
        dom = f"org{i}.org"
        lbl = 1 if i % 3 == 0 else 0
        n_urls = 1 if i < 30 else (3 if i < 50 else 8)
        for j in range(n_urls):
            p = normalize_url(f"https://www.{dom}/page/{j}")
            rows.append(
                {
                    "url_fingerprint": p.url_fingerprint,
                    "registrable_domain": p.registrable_domain,
                    "standard_label": lbl,
                }
            )
    df = pd.DataFrame(rows)
    df["split"] = assign_domain_stratified_splits(df, seed=42)
    proof = verify_split_integrity(df)
    assert proof["zero_domain_overlap_verified"] is True
    assert proof["zero_canonical_url_overlap_verified"] is True
    assert proof["domain_overlaps"] == {"train_val": 0, "train_test": 0, "val_test": 0}


@pytest.mark.ml
def test_classification_metrics_positive_class_and_confusion_matrix() -> None:
    # 1 = phishing (positive), 0 = legitimate (negative)
    y_true = np.array([0, 0, 0, 0, 1, 1, 1, 1], dtype=np.int32)
    y_pred = np.array([0, 0, 0, 1, 0, 1, 1, 1], dtype=np.int32)  # TN=3, FP=1, FN=1, TP=3
    y_score = np.array([0.1, 0.2, 0.3, 0.7, 0.4, 0.8, 0.9, 0.95], dtype=np.float64)

    m = compute_binary_classification_metrics(y_true, y_pred, y_score, score_type="probability")
    assert m["positive_class"] == 1
    assert m["confusion_matrix"]["tn"] == 3
    assert m["confusion_matrix"]["fp"] == 1
    assert m["confusion_matrix"]["fn"] == 1
    assert m["confusion_matrix"]["tp"] == 3
    assert m["accuracy"] == pytest.approx(0.75)
    assert m["precision"] == pytest.approx(0.75)
    assert m["recall"] == pytest.approx(0.75)
    assert m["specificity"] == pytest.approx(0.75)
    assert m["false_positive_rate"] == pytest.approx(0.25)
    assert m["f1_score"] == pytest.approx(0.75)
    assert m["roc_auc"] > 0.8
    assert m["pr_auc"] > 0.8
    assert m["brier_score"] is not None
    assert m["log_loss"] is not None


@pytest.mark.ml
def test_threshold_selection_and_calibration_for_prob_and_svm_margins() -> None:
    rng = np.random.default_rng(42)
    y_true = np.array([0] * 100 + [1] * 50, dtype=np.int32)
    probs = np.concatenate([rng.uniform(0.05, 0.45, 100), rng.uniform(0.55, 0.95, 50)])
    margins = np.concatenate([rng.uniform(-2.0, -0.1, 100), rng.uniform(0.1, 2.5, 50)])

    sweep_p = sweep_thresholds(y_true, probs, score_type="probability")
    sel_p = select_operating_threshold(sweep_p, score_type="probability")
    assert 0.05 <= sel_p["selected_threshold"] <= 0.95
    assert sel_p["provisional_operating_point"]["false_positive_rate"] <= 0.05

    sweep_m = sweep_thresholds(y_true, margins, score_type="decision_margin")
    sel_m = select_operating_threshold(sweep_m, score_type="decision_margin")
    assert sel_m["score_type"] == "decision_margin"
    assert sel_m["provisional_operating_point"]["f1_score"] > 0.9

    cal_p = evaluate_calibration(y_true, probs, score_type="probability")
    assert cal_p["applicable"] is True
    assert cal_p["calibration_applied"] is False
    assert 0.0 <= cal_p["ece_uniform_10bin"] <= 1.0

    cal_m = evaluate_calibration(y_true, margins, score_type="decision_margin")
    assert cal_m["applicable"] is False


@pytest.mark.ml
def test_all_six_pipelines_train_predict_and_verify_artifact_integrity(tmp_path: Path) -> None:
    urls = [
        f"https://www.legit-site-{i}.org/docs/page/{i}" for i in range(40)
    ] + [
        f"http://secure-login-verify-{i}.198-51-100.xyz/auth/confirm?id={i}&tok=%61%62%63"
        for i in range(40)
    ]
    y = np.array([0] * 40 + [1] * 40, dtype=np.int32)
    x_df = extract_features_dataframe(urls)
    x_mat = x_df.to_numpy(dtype=np.float32)

    for model_name in MODEL_NAMES:
        params = {"n_estimators": 10, "max_depth": 5} if model_name == "random_forest" else {}
        if model_name == "knn":
            params = {"n_neighbors": 3}
        pipe = build_model_pipeline(model_name, params=params, random_state=42, n_jobs=1)
        pipe.fit(x_mat, y)
        scores, score_type = get_positive_scores(pipe, x_mat)
        assert len(scores) == len(y)
        if model_name == "svm":
            assert score_type == "decision_margin"
        else:
            assert score_type == "probability"
            assert np.all((scores >= 0.0) & (scores <= 1.0))

    # Test artifact persistence, SHA-256 verification, tamper rejection, and single/batch prediction parity
    lr_pipe = build_model_pipeline("logistic_regression", random_state=42)
    lr_pipe.fit(x_mat, y)
    m_dir = tmp_path / "artifacts" / "models" / "logistic_regression"
    meta_dir = tmp_path / "artifacts" / "model_metadata"
    m_dir.mkdir(parents=True)
    meta_dir.mkdir(parents=True)
    m_file = m_dir / "model.joblib"
    joblib.dump(lr_pipe, m_file)
    sha = compute_file_sha256(m_file)

    metadata = {
        "model_name": "logistic_regression",
        "model_version": "test-v1",
        "role": "experimental_comparison",
        "training_dataset_id": "synthetic_test",
        "dataset_manifest_version": "1.0",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "training_split_id": "synthetic_split",
        "hyperparameters": {},
        "preprocessing_steps": ["StandardScaler"],
        "positive_class_definition": "1 = phishing (0 = legitimate / benign)",
        "training_date_utc": "2026-11-20T00:00:00+00:00",
        "environment": {"python": "3.14"},
        "random_seed": 42,
        "selected_operating_threshold": 0.5,
        "score_type": "probability",
        "validation_metrics": {},
        "test_metrics": {},
        "known_limitations": ["synthetic test"],
        "artifact_relative_path": "artifacts/models/logistic_regression/model.joblib",
        "artifact_sha256": sha,
    }
    assert validate_model_metadata(metadata)["valid"] is True
    (meta_dir / "logistic_regression_metadata.json").write_text(
        json.dumps(metadata), encoding="utf-8"
    )

    loaded: LoadedModelArtifact = load_model_artifact(
        "logistic_regression", verify_sha256=True, project_root=tmp_path
    )
    single_out = predict_url(urls[0], loaded)
    batch_out = predict_urls_batch([urls[0], urls[-1]], loaded)
    assert single_out["raw_score"] == pytest.approx(float(batch_out["raw_scores"][0]), abs=1e-5)
    assert single_out["predicted_label"] == int(batch_out["predicted_labels"][0])

    # Tamper with artifact bytes and confirm SHA-256 verification fails
    m_file.write_bytes(m_file.read_bytes() + b"tampered")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        load_model_artifact("logistic_regression", verify_sha256=True, project_root=tmp_path)


@pytest.mark.ml
def test_live_locked_splits_and_saved_model_artifacts() -> None:
    if not MODEL_REGISTRY_PATH.exists():
        pytest.skip("Block 3 training artifacts not yet generated on disk.")

    if SPLIT_MANIFEST_PARQUET.exists():
        assert SPLIT_MANIFEST_PARQUET.stat().st_size > 0
    assert SPLIT_SUMMARY_JSON.exists()
    split_sum = json.loads(SPLIT_SUMMARY_JSON.read_text(encoding="utf-8"))
    assert split_sum["leakage_verification"]["zero_domain_overlap_verified"] is True
    assert split_sum["leakage_verification"]["zero_canonical_url_overlap_verified"] is True

    registry = load_model_registry()
    assert set(registry["models"].keys()) == set(MODEL_NAMES)
    champion = registry["selection_decision"]["provisional_production_candidate"]
    assert champion in MODEL_NAMES

    # Verify every saved artifact loads cleanly with matching SHA-256 and predicts on known structural URLs
    sample_url = "https://accounts.example.com/signin/v2/identifier?hl=en"
    for mname in MODEL_NAMES:
        meta_path = METADATA_DIR / f"{mname}_metadata.json"
        assert meta_path.exists()
        art = load_model_artifact(mname, verify_sha256=True)
        out = predict_url(sample_url, art)
        assert out["predicted_label"] in (0, 1)
        assert out["feature_schema_version"] == FEATURE_SCHEMA_VERSION
