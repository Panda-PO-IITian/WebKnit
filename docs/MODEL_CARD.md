# WebKnit — Model Card (`random_forest`, `v1.0.0-block3`)

## 1. Model Identity & Artifact Provenance

| Field | Value |
| --- | --- |
| **Product** | **WebKnit** — Offline URL-Only Statistical ML Classifier (Stage 3 / Block 3) |
| **Model Name** | `random_forest` (`sklearn.ensemble.RandomForestClassifier` inside `sklearn.pipeline.Pipeline`) |
| **Model Version** | `v1.0.0-block3` |
| **Designation** | **Provisional Production Candidate** (selected strictly on validation prior to test evaluation) |
| **Training Date (UTC)** | `2026-11-19T20:04:19Z` |
| **Artifact Path** | [`artifacts/models/random_forest/model.joblib`](../artifacts/models/random_forest/model.joblib) |
| **Artifact Size** | `27,399,204` bytes (`26.13 MiB`, `joblib` compress=3) |
| **Artifact SHA-256** | `ae023023407ff5f40b4ee7fed8ea1591ab99878ef1f08efa90f0032fdfe34176` |
| **Metadata Record** | [`artifacts/model_metadata/random_forest_metadata.json`](../artifacts/model_metadata/random_forest_metadata.json) |
| **Positive Class Definition** | `1 = phishing`, `0 = legitimate / benign` |
| **Locked Operating Threshold** | `0.40` on raw ensemble positive-class vote proportion (`predict_proba[:, 1]`) |
| **Calibration Applied** | **None** (raw model scores preserved intentionally; see Section 6) |
| **Random Seed** | `42` |
| **Environment** | Python `3.14.7`, scikit-learn `1.9.1`, NumPy `2.5.5`, Pandas `3.1.1`, `tldextract 5.4.0`, Windows-11 |

---

## 2. Intended Use & Out-of-Scope Uses

### Intended Use
- **Primary Role**: Fast, deterministic, offline URL-lexical risk scoring component inside WebKnit's multi-layer phishing analysis pipeline (to be combined with brand intelligence, DNS/RDAP/TLS checks, and evidence synthesis in later blocks).
- **Research Role**: Reproducible benchmark ensemble inside WebKnit's Researcher Dashboard and academic evaluation suite.

### Out-of-Scope / Prohibited Uses
- **Never use as a standalone automated blocking decision** on live consumer traffic without corroborating domain reputation, brand verification, and infrastructure evidence.
- **Never interpret raw scores (`0.0`–`1.0`) as true real-world phishing probabilities** — scores reflect training corpus prevalence (`34.78%` phishing), not live browsing base rates (`< 0.1%`–`1%`).
- **Not designed to detect webpage-content-only or compromised-trusted-host phishing** (e.g., credential forms hosted on `new.express.adobe.com`, `amazonaws.com`, or compromised WordPress blogs with ordinary URLs).

---

## 3. Training Data, Preprocessing & Architecture

- **Approved Training Corpus**: `webknit_url_corpus_v1` = canonical-deduplicated union of Block-2-approved `mendeley_phishing_2024_combined` (`E1`), `mendeley_phishing_2024_phishing_only` (`E2`), and `uci_967_phiusiil` (`A`, URL+label only). Total `732,207` unique canonical URLs across `308,889` offline-PSL registrable domains (`0` unresolved label conflicts).
- **Split Architecture (`split_v1_domain_grouped_seed42`)**:
  - `train`: `463,898` URLs (`218,763` domains, `34.78%` phishing)
  - `val`: `134,831` URLs (`45,064` domains, `34.15%` phishing)
  - `test`: `133,478` URLs (`45,062` domains, `34.47%` phishing)
  - Verified **`0` registrable-domain overlap** and **`0` canonical-URL overlap** across all partition pairs.
- **Feature Schema (`url_features_v1`)**: `36` strictly offline, scheme-invariant URL features (`ml/features/url_extractor.py`). Protocol (`http://` vs `https://`) is excluded from all 36 features (verified bit-for-bit invariant in unit tests).
- **In-Pipeline Preprocessing**: `FiniteFloat32Transformer` (verifies `36` finite `float32` columns; no scaling needed for tree splits).
- **Selected Hyperparameters** (3-fold `StratifiedGroupKFold` CV strictly inside `train`):
  - `n_estimators = 150`, `max_depth = 24`, `min_samples_leaf = 5`, `max_features = "sqrt"`, `criterion = "gini"`, `random_state = 42`.
- **Operational Profile**: Fit time `67.50 s`, CV tuning time `658.46 s` (5 trials), single-URL inference latency `34.52 ms/URL` (measured with `n_jobs=4` overhead; batch throughput `5.92 ms / 1,000 URLs`).

---

## 4. Quantitative Performance Summary

### Primary In-Distribution Generalization (Unseen Registrable Domains)

| Metric | Validation (`n=134,831`, locked `thr=0.40`) | Held-Out Test (`n=133,478`, locked `thr=0.40`) | Held-Out Test 95% Domain-Cluster Bootstrap CI (`B=200`) |
| --- | ---: | ---: | --- |
| **Accuracy** | `0.9408` | `0.9456` | — |
| **Precision** | `0.9604` | `0.9474` | `[0.9152, 0.9635]` |
| **Recall (Phishing Detection Rate)** | `0.8623` | `0.8917` | `[0.8468, 0.9202]` |
| **F1-Score** | `0.9087` | `0.9187` | `[0.8837, 0.9407]` |
| **Specificity (TNR)** | `0.9815` | `0.9739` | — |
| **False Positive Rate (FPR)** | `0.0185` | `0.0261` | `[0.0200, 0.0328]` |
| **ROC-AUC** | `0.9686` | `0.9758` | `[0.9644, 0.9824]` |
| **PR-AUC (Average Precision)** | `0.9612` | `0.9690` | `[0.9456, 0.9822]` |
| **Brier Score (Raw Scores)** | `0.0508` | `0.0443` | — |
| **Log Loss (Raw Scores)** | `0.1833` | `0.1637` | — |
| **ECE (10-Bin Uniform)** | `0.0172` | `0.0280` | — |

**Held-Out Test Confusion Matrix (`n = 133,478`)**: `TN = 85,184 (63.82%)`, `FP = 2,279 (1.71%)`, `FN = 4,983 (3.73%)`, `TP = 41,032 (30.74%)`.

### Independent External Generalization Stress Test (`URL-Phish V2` Unseen Domains)
- Evaluated ONCE with zero retraining/re-tuning on `88,840` unseen-domain URLs (`81,750` domains; `83,023` legitimate [`93.45%`], `5,817` phishing [`6.55%`]):
  - **ROC-AUC = `0.9167`** (highest of all 6 models), **Recall = `95.51%`**, **PR-AUC = `0.4910`**, **Precision = `18.07%`**, **FPR = `30.35%`**, **F1 = `0.3039`**.
  - **Observed shift**: Severe covariate shift in bare-apex legitimate URLs (`subdomain_count == 0` is `0.09%` of legitimate URLs in training vs **`20.56%`** in `URL-Phish V2`) combined with a `5.3×` drop in phishing prevalence (`34.78% -> 6.55%`).

---

## 5. Key Predictive Signals & Subgroup Performance

- **Top Validation Permutation Importances (PR-AUC drop)**: `subdomain_to_host_ratio` (`0.2026`), `subdomain_count` (`0.0290`), `hostname_label_count` (`0.0144`), `avg_hostname_label_length` (`0.0134`), `public_suffix_length` (`0.0132`), `registrable_domain_length` (`0.0129`), `suspicious_keyword_count` (`0.0111`), `hostname_entropy` (`0.0091`).
- **Strong Subgroups (Held-Out Test)**: HTTPS URLs (`Rec = 98.07%`, `FPR = 2.60%`, `PR-AUC = 0.9883`), `E1` combined (`F1 = 0.9231`, `FPR = 2.19%`), `E2` modern HTTPS phishing (`Rec = 98.20%`), multi-URL domains (`F1 = 0.9594`, `Rec = 96.07%`), medium/long URLs (`F1 = 0.9545`–`0.9704`), raw IP hosts (`Rec = 100.0%`, `795/795`).
- **Weak / High-Risk Subgroups (Held-Out Test)**:
  - **Single-URL domains (`n=39,114`)**: Recall drops to **`66.67%`** (`F1 = 0.7661`, `3,599` FNs).
  - **Short URLs `< 30` chars (`n=45,833`)**: Recall drops to **`77.07%`** (`F1 = 0.8387`, `3,730` FNs).
  - **Non-traditional gTLDs (`tld_other_gtld`, `n=4,629`)**: FPR surges to **`27.03%`** (`143/529` benign sites flagged).
  -  **External legitimate URLs**: FPR is **30.35%** overall and **98.93%** for URLs with zero subdomains (16,888 of 17,071).

---

## 6. Calibration, Ethical & Operational Caveats

1. **Uncalibrated Raw Scores**: Overall validation ECE (`0.0172`) masks substantial mid-range under-confidence (`[0.4, 0.7]` raw bins show `0.18–0.20` calibration gaps, where empirical phishing prevalence is `64%–84%`) and per-source drift (`E1` ECE `0.0268` vs `E2` `0.1911` vs `PhiUSIIL` `0.0442`). Post-hoc calibration was deliberately **not** auto-applied because benchmark prevalence does not match live browsing prevalence.
2. **Known Failure Modes**: Living-off-trusted-sites phishing (`new.express.adobe.com`, `repl.co`, `amazonaws.com`), short clean root-domain phishing (`80.6%` of test FNs), and multi-tenant user subdomains (`blogspot.com`, `tripod.com`, `47.0%` of test FPs).
3. **Security Posture**: Strictly offline string parsing (`0` network/DNS calls); local SHA-256 verified artifact loading only (`ml/inference/model_loader.py`); no arbitrary external model uploads.
4. **Comparison Context**: All five alternative models (`logistic_regression`, `decision_tree`, `knn`, `naive_bayes`, `svm`) are archived as `experimental_comparison` models under `artifacts/models/` with identical metadata contracts for side-by-side Researcher Dashboard inspection.
