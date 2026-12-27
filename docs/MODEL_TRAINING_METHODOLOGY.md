# WebKnit — Model Training, Tuning & Evaluation Methodology

This document records the exact statistical and software-engineering protocol governing WebKnit's six-model comparison in Block 3.

---

## 1. Corpus & Leakage-Resistant Domain-Grouped Splitting

- **Approved Corpus**: `webknit_url_corpus_v1` (`732,207` unique canonical URLs across `308,889` unique registrable domains; `478,795` legitimate [`65.39%`] and `253,412` phishing [`34.61%`]), assembled from Block 2 approved non-redundant sources `E1` + `E2` + `A` ([`docs/DATASET_SELECTION_DECISIONS.md`](DATASET_SELECTION_DECISIONS.md)).
- **Grouping Unit**: Offline Public Suffix List `registrable_domain` (`tldextract 5.4.0`, `include_psl_private_domains=False`). All URLs belonging to the same registrable domain—including shared hosting platforms like `*.web.app`, `*.firebaseapp.com`, `*.weeblysite.com`, and `*.pages.dev`—are assigned strictly to a single partition.
- **Domain-Size-Stratified 70 / 15 / 15 Split (`seed = 42`)**: Domains are stratified by `(size_bucket × class_profile)` so train, validation, and test simultaneously balance row share (~70/15/15), registrable-domain count (~70/15/15), domain-size distribution, and natural class prevalence.
- **Immutability**: Locked partitions are saved in `data/manifests/splits/split_manifest_v1.parquet` and `split_summary_v1.json` with SHA-256 verification and hard zero-leakage assertions.

---

## 2. Strict Anti-Leakage Evaluation Separation

1. **Pre-Training Feature Quality Audit**: Executed strictly on the training split (`train`).
2. **In-Pipeline Preprocessing**: Every learned transformer (`StandardScaler` for Logistic Regression, KNN, and Linear SVM) resides inside a scikit-learn `Pipeline` fitted solely on training folds/splits—never on the full dataset before splitting. Tree models (`DecisionTreeClassifier`, `RandomForestClassifier`) and `GaussianNB` avoid unnecessary scaling.
3. **Group-Aware Cross-Validation Tuning**: Hyperparameter tuning uses 3-fold `StratifiedGroupKFold(n_splits=3)` grouped by `registrable_domain` strictly inside the training split, selecting hyperparameters by mean CV **PR-AUC (Average Precision)** while also logging CV ROC-AUC, CV F1, and training-vs-CV F1 overfitting gaps.
4. **Validation-Only Decisions**: Operating threshold selection, raw-score reliability diagnostics, and provisional model selection use **validation data exclusively**.
5. **Single Locked Held-Out Test & External Evaluation**: Once all six pipelines and thresholds are locked, they are evaluated **once** on the held-out `test` split (with `B = 200` domain-grouped cluster bootstrap 95% confidence intervals, `seed = 42`) and **once** on the independent unseen-domain `URL-Phish V2` external benchmark (`88,840` URLs across `81,750` unseen domains). No re-tuning is performed after viewing test results.

---

## 3. Baselines & Six Required Traditional ML Models

- **Non-Learning Baselines**: `DummyClassifier(strategy="most_frequent")` and `DummyClassifier(strategy="stratified", random_state=42)` establish zero-skill floors (not counted among the six supervised models).
- **Six Supervised Models**:
  1. **Logistic Regression** (`StandardScaler` + `LogisticRegression(solver="lbfgs", max_iter=1000)`): 8 CV trials (`C ∈ {0.01, 0.1, 1.0, 10.0}` × `class_weight ∈ {None, "balanced"}`).
  2. **Decision Tree** (`DecisionTreeClassifier`): 16 CV trials (`max_depth ∈ {8, 12, 16, 22}` × `min_samples_leaf ∈ {15, 50}` × `class_weight ∈ {None, "balanced"}`).
  3. **Random Forest** (`RandomForestClassifier`, `n_jobs=4`): 5 controlled CV trials spanning `n_estimators ∈ {80, 100, 150}`, `max_depth ∈ {16, 20, 22, 24}`, `min_samples_leaf ∈ {5, 10, 25}`, and `max_features ∈ {"sqrt", 0.5}`.
  4. **K-Nearest Neighbors** (`StandardScaler` + `KNeighborsClassifier(algorithm="brute", n_jobs=4)`): Trained on a **documented deterministic domain-grouped stratified subset of `~40,000` training rows (`seed = 42`)** due to host hardware constraints (`AMD Ryzen 3 5300U`, `7.33 GB` RAM) while evaluated on the **exact same full locked validation and held-out test sets**. 7 CV trials comparing `n_neighbors ∈ {5, 11, 21, 35}`, `weights ∈ {"uniform", "distance"}`, and `metric ∈ {"euclidean", "cosine"}`.
  5. **Gaussian Naive Bayes** (`GaussianNB`): 4 CV trials (`var_smoothing ∈ {1e-9, 1e-7, 1e-5, 1e-3}`). Chosen over Multinomial/Categorical NB because `url_features_v1` mixes continuous ratios, entropies, counts, and binary flags; Gaussian/independence assumption violations are explicitly analyzed in calibration and error reports.
  6. **Linear SVM** (`StandardScaler` + `LinearSVC(dual=False, max_iter=3000)`): 8 CV trials (`C ∈ {0.01, 0.1, 1.0, 10.0}` × `class_weight ∈ {None, "balanced"}`). Uses native `decision_function` signed margins for ROC-AUC, PR-AUC, and threshold sweeping without pretending raw margins are probabilities. Nonlinear RBF SVM is intentionally omitted on 512k training rows (`O(n²)`–`O(n³)` scaling on 7.33 GB RAM).

---

## 4. Positive-Class Semantics, Thresholding & Calibration Policy

- **Positive Class (`1`)**: Phishing URL (`0` = legitimate / benign).
  - `TP`: Phishing correctly flagged as phishing.
  - `TN`: Legitimate URL correctly cleared as legitimate.
  - `FP` *(False Alarm)*: Legitimate URL wrongly flagged as phishing.
  - `FN` *(Missed Phishing)*: Phishing URL wrongly cleared as legitimate.
- **Validation Operating-Point Policy**: Inspect candidate thresholds across High-Recall (`FPR <= 15%`), Balanced-F1 (unconstrained max F1), and Low-FPR (`FPR <= 3%`) regimes; lock the provisional operating threshold maximizing validation **F1-score subject to `FPR <= 5%`** to prevent excessive false alarms on legitimate websites while maintaining strong phishing recall.
- **Raw Score Preservation (No Automatic Calibration)**: Raw scores are retained and diagnosed via 10-bin uniform/quantile ECE, Brier score, Log loss, reliability diagrams, and per-source calibration drift. Neither isotonic nor sigmoid calibration is automatically enabled in Block 3, and raw scores are explicitly NOT represented as real-world browsing probabilities.
