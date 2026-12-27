"""Offline checks using only packaged files."""

import hashlib
import json
from pathlib import Path

import joblib
import numpy as np

from ml.features.feature_schema import FEATURE_NAMES
from ml.features.url_extractor import extract_features_dataframe

HERE = Path(__file__).resolve().parent
RECORD = json.loads((HERE / "results.json").read_text(encoding="utf-8"))


def test_artifact_identity_and_feature_order():
    baseline = HERE.parents[1] / "artifacts/models/random_forest/model.joblib"
    for p in (baseline, HERE / "candidate.joblib", HERE / "control.joblib"):
        assert hashlib.sha256(p.read_bytes()).hexdigest() == RECORD["sha256"][p.name]
    assert list(FEATURE_NAMES) == RECORD["features"]


def test_offline_candidate_probabilities():
    model = joblib.load(HERE / "candidate.joblib")
    x = extract_features_dataframe(["https://example.org/", "https://www.example.org/"])
    p = model.predict_proba(x.to_numpy(dtype=np.float32))
    assert list(model.classes_) == [0, 1]
    assert p.shape == (2, 2) and np.isfinite(p).all()
    assert ((p >= 0) & (p <= 1)).all()
    np.testing.assert_allclose(p.sum(axis=1), 1)


def test_metrics_consistent():
    for split, n in (
        ("validation", 134831),
        ("synthetic", 10000),
        ("test", 133478),
        ("external", 88840),
    ):
        for row in RECORD["results"][split].values():
            tp, fp, tn, fn = (row[k] for k in ("tp", "fp", "tn", "fn"))
            assert tp + fp + tn + fn == n
            assert fp == row["zero"]["false_alarms"] + row["other"]["false_alarms"]
            assert row["f1"] == 2 * tp / (2 * tp + fp + fn)
            assert row["fpr"] == fp / (tn + fp)
