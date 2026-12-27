"""Automated tests for URL feature extraction, schema contracts, parity, and structural examples."""

from __future__ import annotations

import numpy as np
import pytest

from ml.features.feature_schema import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from ml.features.feature_validation import FeatureValidationError, validate_feature_dataframe
from ml.features.url_extractor import (
    extract_features_dataframe,
    extract_url_feature_vector,
    extract_url_features,
)

# Fixed offline structural URL examples (never visited or resolved online)
KNOWN_STRUCTURAL_EXAMPLES: dict[str, str] = {
    "legit_login_https": "https://accounts.example.com/signin/v2/identifier?continue=home&hl=en",
    "legit_deep_path": "https://en.wikipedia.org/wiki/Statistical_learning_theory/Overview",
    "legit_query_search": "https://www.example.org.in/search?q=machine+learning&page=2&sort=asc",
    "http_institutional": "http://www.university.ac.uk/departments/computer-science/",
    "https_institutional": "https://www.university.ac.uk/departments/computer-science/",
    "ip_literal_port": "http://198.51.100.42:8080/portal/verify?id=99",
    "punycode_idn": "https://xn--mnchen-3ya.de/login/account",
    "suspicious_nested_host": "https://secure-verify-account.login-update.example-host.xyz/auth/a1b2c3d4e5f60718293a/index.php",
    "known_shortener": "https://bit.ly/3xExample",
    "percent_encoded_path": "https://example.com/redirect?to=%68%74%74%70%3A%2F%2Ftarget.example.net//step",
}


@pytest.mark.ml
def test_feature_schema_has_36_unique_ordered_features() -> None:
    assert FEATURE_SCHEMA_VERSION == "url_features_v1"
    assert len(FEATURE_NAMES) == 36
    assert len(set(FEATURE_NAMES)) == 36
    assert "is_https" not in FEATURE_NAMES
    assert "dataset_id" not in FEATURE_NAMES


@pytest.mark.ml
def test_training_and_inference_feature_parity() -> None:
    urls = list(KNOWN_STRUCTURAL_EXAMPLES.values())
    batch_df = extract_features_dataframe(urls)
    val_res = validate_feature_dataframe(batch_df, raise_on_error=True)
    assert val_res["valid"] is True
    assert list(batch_df.columns) == list(FEATURE_NAMES)

    for idx, url in enumerate(urls):
        single_dict = extract_url_features(url)
        single_vec = extract_url_feature_vector(url)
        batch_row = batch_df.iloc[idx].to_numpy(dtype=np.float32)

        assert list(single_dict.keys()) == list(FEATURE_NAMES)
        np.testing.assert_allclose(single_vec, batch_row, rtol=1e-6, atol=1e-6)


@pytest.mark.ml
def test_known_structural_examples_offline_behavior() -> None:
    # 1. Legitimate login URL extracts bounded keyword counts without hardcoding any verdict
    login_feats = extract_url_features(KNOWN_STRUCTURAL_EXAMPLES["legit_login_https"])
    assert login_feats["suspicious_keyword_count"] >= 1
    assert login_feats["query_param_count"] == 2
    assert login_feats["path_segment_count"] == 3
    assert login_feats["is_ip_host"] == 0

    # 2. HTTP vs HTTPS on identical URL yields BIT-FOR-BIT IDENTICAL 36-feature vector
    #    (strict proof of zero protocol-scheme leakage, including url_length and path_to_url_ratio)
    f_http = extract_url_features(KNOWN_STRUCTURAL_EXAMPLES["http_institutional"])
    f_https = extract_url_features(KNOWN_STRUCTURAL_EXAMPLES["https_institutional"])
    assert f_http == f_https
    v_http = extract_url_feature_vector(KNOWN_STRUCTURAL_EXAMPLES["http_institutional"])
    v_https = extract_url_feature_vector(KNOWN_STRUCTURAL_EXAMPLES["https_institutional"])
    np.testing.assert_array_equal(v_http, v_https)
    assert f_http["public_suffix_length"] == len("ac.uk")

    # 3. IP host + explicit port
    f_ip = extract_url_features(KNOWN_STRUCTURAL_EXAMPLES["ip_literal_port"])
    assert f_ip["is_ip_host"] == 1
    assert f_ip["has_explicit_port"] == 1
    assert f_ip["public_suffix_length"] == 0
    assert f_ip["hostname_label_count"] == 0

    # 4. Punycode IDN
    f_puny = extract_url_features(KNOWN_STRUCTURAL_EXAMPLES["punycode_idn"])
    assert f_puny["is_punycode"] == 1

    # 5. Suspicious nested hyphenated host + long hex token
    f_susp = extract_url_features(KNOWN_STRUCTURAL_EXAMPLES["suspicious_nested_host"])
    assert f_susp["subdomain_count"] == 2
    assert f_susp["has_brand_like_subdomain_depth"] == 1
    assert f_susp["has_hex_or_long_encoded_run"] == 1
    assert f_susp["suspicious_keyword_in_host"] >= 3

    # 6. Known shortener
    f_short = extract_url_features(KNOWN_STRUCTURAL_EXAMPLES["known_shortener"])
    assert f_short["is_known_shortener"] == 1

    # 7. Percent-encoded + double-slash in query/path
    f_enc = extract_url_features(KNOWN_STRUCTURAL_EXAMPLES["percent_encoded_path"])
    assert f_enc["percent_encoded_count"] >= 3
    assert f_enc["double_slash_in_path"] == 1


@pytest.mark.ml
def test_schema_validation_rejects_invalid_numeric_and_order_errors() -> None:
    valid_df = extract_features_dataframe(
        ["https://example.com/a", "https://example.org/b?x=1"]
    )
    assert validate_feature_dataframe(valid_df, raise_on_error=True)["valid"] is True

    # Missing column
    with pytest.raises(FeatureValidationError, match="Missing expected features"):
        validate_feature_dataframe(valid_df.drop(columns=["url_length"]))

    # Extra unexpected column
    extra_df = valid_df.copy()
    extra_df["is_https"] = 1
    with pytest.raises(FeatureValidationError, match="Unexpected extra features"):
        validate_feature_dataframe(extra_df)

    # Wrong column order
    reordered = valid_df[list(reversed(FEATURE_NAMES))]
    with pytest.raises(FeatureValidationError, match="order"):
        validate_feature_dataframe(reordered)

    # NaN value
    nan_df = valid_df.copy()
    nan_df["url_entropy"] = nan_df["url_entropy"].astype(np.float64)
    nan_df.loc[0, "url_entropy"] = np.nan
    with pytest.raises(FeatureValidationError, match="NaN"):
        validate_feature_dataframe(nan_df)

    # Infinite value
    inf_df = valid_df.copy()
    inf_df["url_entropy"] = inf_df["url_entropy"].astype(np.float64)
    inf_df.loc[0, "url_entropy"] = np.inf
    with pytest.raises(FeatureValidationError, match="infinite"):
        validate_feature_dataframe(inf_df)

    # Range violation (negative length)
    neg_df = valid_df.copy()
    neg_df.loc[0, "url_length"] = -5
    with pytest.raises(FeatureValidationError, match="outside allowed bounds"):
        validate_feature_dataframe(neg_df)

    # Binary indicator violation
    bad_bin = valid_df.copy()
    bad_bin.loc[0, "is_ip_host"] = 2
    with pytest.raises(FeatureValidationError, match="outside allowed bounds"):
        validate_feature_dataframe(bad_bin)
