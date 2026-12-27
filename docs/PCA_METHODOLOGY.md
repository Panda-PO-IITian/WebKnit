# WebKnit — Principal Component Analysis (PCA) Methodology (Block 4)

- **Canonical Implementation**: [`ml/dimensionality_reduction/pca_pipeline.py`](../ml/dimensionality_reduction/pca_pipeline.py), [`pca_evaluation.py`](../ml/dimensionality_reduction/pca_evaluation.py), [`pca_visualization.py`](../ml/dimensionality_reduction/pca_visualization.py).
- **Input Corpus & Feature Schema**: Locked Block 3 training partition (`train`, `n = 463,898` rows across `218,763` registrable domains) and validation partition (`val`, `n = 134,831` rows across `45,064` domains) over the `36` offline, scheme-invariant `url_features_v1` features.
- **Strict Anti-Leakage Discipline**:
  1. Class labels (`0 = legitimate`, `1 = phishing`) are **never** passed into scalers or PCA eigenvectors.
  2. All learned preprocessing transformers and PCA decompositions are fit **exclusively on `train`**. Validation rows are projected using the already-fitted training pipeline.
  3. Held-out phishing `test` (`n = 133,478`) and external `URL-Phish V2` (`n = 88,840`) are **never** touched during Block 4 PCA experimentation or classifier comparisons.

---

## 1. Feature-Type Heterogeneity & Three Preprocessing Experiments (A, B, C)

The 36 engineered URL features combine heterogeneous measurement scales:
- **7 binary indicators (`{0, 1}`)**: `double_slash_in_path`, `is_ip_host`, `is_punycode`, `has_explicit_port`, `is_known_shortener`, `has_hex_or_long_encoded_run`, `has_brand_like_subdomain_depth`.
- **4 bounded ratios (`[0, 1]`)**: `path_to_url_ratio`, `url_digit_ratio`, `hostname_digit_ratio`, `subdomain_to_host_ratio`.
- **2 Shannon entropies (`[0, 8]` bits)**: `hostname_entropy`, `url_entropy`.
- **5 low-skew structural measures**: `hostname_label_count`, `subdomain_count`, `avg_hostname_label_length`, `public_suffix_length`, `registrable_domain_length`.
- **18 right-skewed nonnegative counts & lengths**: `url_length`, `hostname_length`, `path_length`, `query_length`, `fragment_length`, `path_segment_count`, `query_param_count`, `url_digit_count`, `hostname_digit_count`, `url_hyphen_count`, `url_dot_count`, `special_char_count`, `at_symbol_count`, `percent_encoded_count`, `hostname_hyphen_count`, `max_hostname_label_length`, `suspicious_keyword_count`, `suspicious_keyword_in_host`.

Because PCA maximizes variance along orthogonal linear combinations, unscaled PCA is scientifically invalid. Three training-only preprocessing pipelines were evaluated:

| Experiment | Pipeline (`ml/dimensionality_reduction/pca_pipeline.py`) | Rationale & Empirical Outcome |
| --- | --- | --- |
| **Exp A (`standard_scaled`)** | `FiniteFloat32 -> StandardScaler` across all 36 features | Equalizes unit variance across all 36 features (`k80=14`, `k90=18`, `k95=22`, `PC1=16.66%`), though extreme right tails (`url_length` max `6,089`, `fragment_length` max `6,056`) still exert leverage. |
| **Exp B (`robust_scaled`)** | `FiniteFloat32 -> RobustScaler(median/IQR)` across all 36 features | **Pathological collapse discovered**: On sparse zero-inflated features where `Q25 == Q75 == 0` (`IQR = 0`), scikit-learn's `RobustScaler` defaults to scale `1.0`, leaving raw extreme lengths (`6,056+`) unscaled so **two outlier axes absorb `97.06%` of total variance (`k80=k90=k95=2`, `λ1=956.4`)**! Documented as an essential methodological caution against blind robust scaling on sparse URL features. |
| **Exp C (`distribution_aware`)** *(Primary)* | `FiniteFloat32 -> SelectiveLog1pTransformer(18 skewed counts/lengths) -> StandardScaler` | Compresses heavy right tails strictly on the 18 nonnegative skewed count/length columns while leaving all binary flags, bounded ratios, entropies, and low-skew measures untransformed before standardization. Yields the cleanest, tightest non-degenerate variance curve (`k80=13`, `k90=17`, `k95=20`, `PC1=18.05%`, validation variance match `81.20% / 89.72% / 94.79%`). |

---

## 2. Decomposition, Variance Targets & Interpretability Rules

- **Solver**: Exact full SVD (`PCA(n_components=36, svd_solver="full", random_state=42)`) fit on `float32` scaled training matrices (`~1.4–1.7 s` fit time).
- **Data-Driven Component Selection**: Rather than forcing arbitrary component counts, component thresholds `k80`, `k90`, and `k95` are computed programmatically from training cumulative explained variance (`np.searchsorted`), alongside Kaiser's criterion ($\lambda \ge 1.0$).
- **Loading Interpretation Caveat**: Principal-component signs are mathematically arbitrary ($-v_j$ preserves the exact same variance as $+v_j$). High loading magnitude indicates strong contribution to an unsupervised axis of variation, **not** direct phishing causation.

---

## 3. Domain-Aware Visualization & Downstream Classification Protocol

- **Exploratory Scatter Plots**: Uses [`sample_domain_aware_indices`](../ml/clustering/sampling.py) (`max_per_domain=1`, `target_rows=8,000`, `seed=42`) on validation projections (`8,000` URLs across `8,000` distinct domains), coloring points by class strictly **after** PCA projection with low opacity (`alpha=0.28`, `s=7`) inside a `0.3%–99.7%` display window.
- **Classification Comparison Protocol**: Compares `Original (36D)` vs `PCA-80% (13D)`, `PCA-90% (17D)`, and `PCA-95% (20D)` using Block 3's locked model hyperparameters for `logistic_regression`, `random_forest`, `svm` (`LinearSVC`), and `knn` (`40,000`-row domain-grouped subset), evaluating exclusively on locked validation (`n = 134,831`) under Block 3's `max F1` subject to `FPR <= 5%` operating policy.
