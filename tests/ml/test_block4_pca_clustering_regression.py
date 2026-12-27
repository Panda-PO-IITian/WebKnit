"""Automated tests for WebKnit Block 4: PCA, K-Means, DBSCAN, Regression, and Artifact Integrity."""

from __future__ import annotations

import inspect
import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from ml.clustering.clustering_metrics import (
    compute_internal_clustering_metrics,
    compute_posthoc_label_diagnostics,
)
from ml.clustering.dbscan import MAX_DBSCAN_ROWS
from ml.clustering.sampling import sample_domain_aware_indices
from ml.data.data_validation import compute_file_sha256
from ml.dimensionality_reduction.pca_evaluation import build_loading_table
from ml.dimensionality_reduction.pca_pipeline import (
    DISTRIBUTION_AWARE_LOG1P_FEATURES,
    PREPROCESSING_MODES,
    SelectiveLog1pTransformer,
    fit_pca_experiment,
)
from ml.features.feature_schema import FEATURE_BY_NAME, FEATURE_NAMES
from ml.features.url_extractor import extract_features_dataframe
from ml.inference.model_loader import MODEL_REGISTRY_PATH
from ml.regression.dataset_audit import (
    ALLOWED_CATEGORICAL_FEATURES,
    ALLOWED_NUMERIC_FEATURES,
    REGRESSION_TARGET_NAME,
    RT_IOT2022_CSV_PATH,
    assert_no_target_leakage,
    audit_and_prepare_rt_iot2022,
)
from ml.regression.preprocessing import build_regression_preprocessor
from ml.regression.regression_metrics import (
    compute_regression_metrics,
    compute_residual_diagnostics,
)
from ml.training.split_manager import SPLIT_MANIFEST_PARQUET, SPLIT_SUMMARY_JSON

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _synthetic_url_matrices(seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    urls_tr = [f"https://www.site{i}.org/docs/p{i}?a={i%5}" for i in range(60)] + [
        f"http://secure-login-{i}.198-51-100.xyz/auth/{i:04x}/confirm?id={i}" for i in range(40)
    ]
    urls_va = [f"https://www.other{i}.com/home/{i}" for i in range(30)] + [
        f"http://verify-acct-{i}.example-host.online/wp-admin/{i}" for i in range(20)
    ]
    x_tr = extract_features_dataframe(urls_tr).to_numpy(dtype=np.float32)
    x_va = extract_features_dataframe(urls_va).to_numpy(dtype=np.float32)
    # Add slight controlled jitter to avoid zero-variance synthetic columns during PCA tests
    x_tr = np.maximum(0.0, x_tr + rng.uniform(0.0, 0.01, size=x_tr.shape).astype(np.float32))
    x_va = np.maximum(0.0, x_va + rng.uniform(0.0, 0.01, size=x_va.shape).astype(np.float32))
    return x_tr, x_va


# =============================================================================
# 1. PCA Tests
# =============================================================================
@pytest.mark.ml
def test_pca_fits_strictly_on_training_and_is_reproducible() -> None:
    x_tr, x_va = _synthetic_url_matrices(seed=42)
    # Deliberately create a wildly shifted validation matrix to verify train scaler is NOT refitted on val
    x_va_shifted = x_va * 50.0 + 100.0

    for mode in PREPROCESSING_MODES:
        exp1 = fit_pca_experiment(x_tr, x_va, preprocessing_mode=mode, random_state=42)
        exp2 = fit_pca_experiment(x_tr, x_va_shifted, preprocessing_mode=mode, random_state=42)

        # Training eigenvectors and variance must be 100% identical regardless of validation values
        assert exp1["explained_variance_ratio"] == exp2["explained_variance_ratio"]
        assert exp1["components_for_targets"] == exp2["components_for_targets"]
        np.testing.assert_allclose(
            exp1["pca_estimator"].components_,
            exp2["pca_estimator"].components_,
            rtol=1e-6,
            atol=1e-6,
        )

        # Explained variance validity & monotonicity
        evr = np.array(exp1["explained_variance_ratio"])
        cum = np.array(exp1["cumulative_explained_variance"])
        assert np.all(evr >= 0.0)
        assert float(np.sum(evr)) == pytest.approx(1.0, abs=1e-3)
        assert np.all(np.diff(cum) >= -1e-6)
        kt = exp1["components_for_targets"]
        assert 1 <= kt["var_80"] <= kt["var_90"] <= kt["var_95"] <= len(FEATURE_NAMES)

        # Validation transformation matches manual training-fitted pipeline transform
        manual_z_val = exp1["pipeline"].transform(x_va).astype(np.float32)
        np.testing.assert_allclose(exp1["z_val"], manual_z_val, rtol=1e-5, atol=1e-5)

    # Verify loadings map to exact FEATURE_NAMES
    loadings = build_loading_table(exp1["pca_estimator"], FEATURE_NAMES, top_n_pcs=3)
    pc1_feats = {r["original_feature"] for r in loadings if r["principal_component"] == "PC1"}
    assert pc1_feats == set(FEATURE_NAMES)


@pytest.mark.ml
def test_selective_log1p_never_transforms_binary_ratios_or_entropies() -> None:
    log_set = set(DISTRIBUTION_AWARE_LOG1P_FEATURES)
    for name in FEATURE_NAMES:
        spec = FEATURE_BY_NAME[name]
        if spec.is_binary or spec.max_value in (1.0, 8.0):
            assert name not in log_set, f"Binary/ratio/entropy feature '{name}' must not be log1p transformed"

    x_tr, _ = _synthetic_url_matrices(seed=7)
    trf = SelectiveLog1pTransformer().fit(x_tr)
    x_out = trf.transform(x_tr)
    for idx, name in enumerate(FEATURE_NAMES):
        if name not in log_set:
            np.testing.assert_array_equal(x_tr[:, idx], x_out[:, idx])
        else:
            np.testing.assert_allclose(x_out[:, idx], np.log1p(x_tr[:, idx]), rtol=1e-6, atol=1e-6)


# =============================================================================
# 2. Clustering Tests (K-Means & DBSCAN)
# =============================================================================
@pytest.mark.ml
def test_domain_aware_sampling_is_reproducible_and_respects_domain_cap() -> None:
    domains = np.array(["mega.com"] * 500 + [f"small{i}.org" for i in range(100)], dtype=object)
    idx1, info1 = sample_domain_aware_indices(domains, target_rows=60, max_per_domain=1, seed=42)
    idx2, info2 = sample_domain_aware_indices(domains, target_rows=60, max_per_domain=1, seed=42)

    np.testing.assert_array_equal(idx1, idx2)
    assert info1 == info2
    assert len(idx1) == 60
    assert info1["unique_domains_selected"] == 60
    assert int(np.sum(domains[idx1] == "mega.com")) <= 1


@pytest.mark.ml
def test_clustering_metrics_handle_noise_and_degenerate_results_safely() -> None:
    rng = np.random.default_rng(42)
    x_blobs = np.vstack([rng.normal(0.0, 0.3, (40, 4)), rng.normal(5.0, 0.3, (40, 4))]).astype(np.float32)

    # Empty input
    res_empty = compute_internal_clustering_metrics(np.empty((0, 4)), np.array([], dtype=np.int32))
    assert res_empty["metrics_valid"] is False
    assert res_empty["silhouette_score"] is None

    # All noise (-1)
    res_noise = compute_internal_clustering_metrics(x_blobs, np.full(80, -1, dtype=np.int32))
    assert res_noise["metrics_valid"] is False
    assert res_noise["status_note"] == "degenerate_all_noise"
    assert res_noise["n_noise"] == 80
    assert res_noise["silhouette_score"] is None

    # Single cluster (all 0)
    res_single = compute_internal_clustering_metrics(x_blobs, np.zeros(80, dtype=np.int32))
    assert res_single["metrics_valid"] is False
    assert res_single["status_note"] == "degenerate_single_cluster"

    # Valid 2 clusters + 10 noise points (5 from each blob)
    lbls = np.array([0] * 35 + [-1] * 5 + [1] * 35 + [-1] * 5, dtype=np.int32)
    res_ok = compute_internal_clustering_metrics(x_blobs, lbls, exclude_noise=True)
    assert res_ok["metrics_valid"] is True
    assert res_ok["n_clusters"] == 2
    assert res_ok["n_noise"] == 10
    assert res_ok["silhouette_score"] > 0.7

    # Post-hoc ARI/NMI diagnostics handle noise safely
    y_true = np.array([0] * 40 + [1] * 40, dtype=np.int32)
    ph = compute_posthoc_label_diagnostics(y_true, lbls)
    assert ph["ari_all"] is not None and ph["ari_non_noise"] is not None
    assert ph["nmi_non_noise"] == pytest.approx(1.0, abs=1e-5)


@pytest.mark.ml
def test_unsupervised_fit_routines_never_pass_y_to_sklearn_fit() -> None:
    from ml.clustering import dbscan, kmeans

    # Verify sklearn KMeans/MiniBatchKMeans/DBSCAN fit_predict calls in source never pass y
    km_src = inspect.getsource(kmeans.run_kmeans_research)
    db_src = inspect.getsource(dbscan.run_dbscan_research)
    assert ".fit_predict(x_tr_sample)" in km_src
    assert ".fit_predict(x_tr_space)" in km_src
    assert ".fit_predict(x_sp)" in db_src
    assert ".fit_predict(x_fin_space)" in db_src
    assert MAX_DBSCAN_ROWS == 10_000


# =============================================================================
# 3. Regression Tests
# =============================================================================
@pytest.mark.ml
def test_regression_leakage_guard_and_metrics_and_train_only_preprocessing() -> None:
    # Leakage guard accepts allowed features and rejects temporal/rate/label columns
    assert_no_target_leakage(list(ALLOWED_NUMERIC_FEATURES) + list(ALLOWED_CATEGORICAL_FEATURES))
    for bad_col in ("flow_duration", "flow_iat.avg", "flow_pkts_per_sec", "active.avg", "Attack_type"):
        with pytest.raises(ValueError, match="leakage"):
            assert_no_target_leakage([*ALLOWED_NUMERIC_FEATURES[:3], bad_col])

    # Regression metrics & residuals correctness
    y_true = np.array([1.0, 2.0, 3.0, 4.0], dtype=np.float64)
    y_pred = np.array([1.0, 2.5, 2.5, 4.0], dtype=np.float64)
    rm = compute_regression_metrics(y_true, y_pred)
    assert rm["mae"] == pytest.approx(0.25)
    assert rm["mse"] == pytest.approx(0.125)
    assert rm["rmse"] == pytest.approx(np.sqrt(0.125), abs=1e-5)
    assert rm["r2"] == pytest.approx(0.9)
    rd = compute_residual_diagnostics(y_true, y_pred)
    assert rd["residual_count"] == len(y_true)
    assert rd["mean_residual"] == pytest.approx(0.0)

    # Non-finite predictions rejected
    with pytest.raises(ValueError, match="non-finite"):
        compute_regression_metrics(y_true, np.array([1.0, np.nan, 3.0, 4.0]))

    # Preprocessing fits strictly on train (unknown categories in val handled cleanly)
    tr_df = pd.DataFrame(
        {
            **{c: np.linspace(0, 10, 20) for c in ALLOWED_NUMERIC_FEATURES},
            "proto": ["tcp"] * 10 + ["udp"] * 10,
            "service": ["http"] * 10 + ["dns"] * 10,
        }
    )
    va_df = pd.DataFrame(
        {
            **{c: np.linspace(100, 200, 5) for c in ALLOWED_NUMERIC_FEATURES},
            "proto": ["icmp"] * 5,
            "service": ["unknown_proto"] * 5,
        }
    )
    prep = build_regression_preprocessor()
    x_tr_t = prep.fit_transform(tr_df)
    x_va_t = prep.transform(va_df)
    assert np.all(np.isfinite(x_tr_t)) and np.all(np.isfinite(x_va_t))
    assert x_tr_t.shape[1] == x_va_t.shape[1]


@pytest.mark.ml
def test_regression_dataset_audit_continuity_and_zero_group_overlap() -> None:
    if not RT_IOT2022_CSV_PATH.exists():
        pytest.skip("UCI RT-IoT2022 supplementary dataset not downloaded.")
    df, audit = audit_and_prepare_rt_iot2022(seed=42)
    assert audit["group_overlaps"] == {"train_val": 0, "train_test": 0, "val_test": 0}
    assert audit["target_unique_values"] > 10_000
    assert df[REGRESSION_TARGET_NAME].dtype.kind == "f"
    assert np.all(np.isfinite(df[REGRESSION_TARGET_NAME].to_numpy()))


# =============================================================================
# 4. General Block 4 Results & Block 3 Immutability Verification
# =============================================================================
@pytest.mark.ml
def test_block3_artifacts_and_splits_untouched_and_block4_outputs_present() -> None:
    # Block 3 locked split manifest SHA-256 unchanged
    split_sum = json.loads(SPLIT_SUMMARY_JSON.read_text(encoding="utf-8"))
    if SPLIT_MANIFEST_PARQUET.exists():
        assert compute_file_sha256(SPLIT_MANIFEST_PARQUET) == split_sum["split_manifest_sha256"]

    # All 6 Block 3 artifacts SHA-256 unchanged
    reg = json.loads(MODEL_REGISTRY_PATH.read_text(encoding="utf-8"))
    for info in reg["models"].values():
        art_path = PROJECT_ROOT / info["artifact_relative_path"]
        assert compute_file_sha256(art_path) == info["artifact_sha256"]

    # Verify Block 4 machine-readable outputs once generated
    pca_json_path = PROJECT_ROOT / "research" / "metrics" / "pca_analysis_v1.json"
    if not pca_json_path.exists():
        pytest.skip("Block 4 research runner has not been executed yet.")

    for rel in (
        "research/metrics/pca_analysis_v1.json",
        "research/metrics/pca_classification_comparison_v1.json",
        "research/metrics/kmeans_results_v1.json",
        "research/metrics/dbscan_results_v1.json",
        "research/regression_lab/regression_results_v1.json",
    ):
        p = PROJECT_ROOT / rel
        assert p.exists() and p.stat().st_size > 100
        payload = json.loads(p.read_text(encoding="utf-8"))
        assert payload.get("schema_version") == "1.0"
