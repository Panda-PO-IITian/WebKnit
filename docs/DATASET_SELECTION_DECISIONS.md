# WebKnit — Preliminary Dataset Selection Decisions

> **Governance Notice:** This document records **preliminary** dataset selection classifications based on Block 2 empirical audits. Final training corpora, multi-source ablation designs, and locked domain-grouped partitions will be finalized during Block 3 (Statistical ML Implementation). No candidate dataset has been irreversibly merged or class-rebalanced.

---

## 1. Candidate Classification Summary

| Candidate | Dataset ID | Clean Unique Rows | Unique Domains | Preliminary Classification | Primary Rationale |
| --- | --- | ---: | ---: | --- | --- |
| **E1** | `mendeley_phishing_2024_combined` (`URL dataset.csv`) | 449,896 | 133,561 | **1. Recommended Primary Candidate** | Best real-world URL structural parity across both classes (85.0% non-root legit paths vs 91.6% non-root phish; 13.3% vs 18.8% queries; 133.6k domains; 0 internal conflicts; clean 70/15/15 split). Requires explicit Block 3 HTTPS-shortcut mitigation. |
| **A** | `uci_967_phiusiil` (`PhiUSIIL_Phishing_URL_Dataset.csv`) | 234,889 | 175,509 | **2. Recommended Supplementary Candidate** | Highest domain diversity (175.5k domains), peer-reviewed provenance, and 48.7% HTTPS phishing. Cannot stand alone as primary due to 100.00% HTTPS + 100.00% root-only legitimate URL bias; webpage columns strictly excluded. |
| **E2** | `mendeley_phishing_2024_phishing_only` (`Phishing URLs.csv`) | 53,602 | 8,932 | **2. Recommended Supplementary Candidate** *(phishing augmentation pool)* | 99.91% disjoint from E1 (`URL dataset.csv`), providing 53,602 modern **89.51% HTTPS** cloud/IPFS/hosted phishing URLs to counteract E1's legacy HTTP-phishing skew during Block 3 ablations. Must NEVER be combined with Dataset F (99.96% duplicate). |
| **C** | `mendeley_url_phish_v2` (`Dataset.csv`) | 115,083 | 90,853 | **4. Useful for Independent Evaluation** | Most recent phishing collection (Nov 2024 – Sept 2025, 91.43% HTTPS phishing), <2.1% overlap with all 2024 pools, and **inverted HTTPS skew** (-56.3 pp: ROR HTTP benign vs HTTPS phishing). Ideal held-out temporal & anti-shortcut external test benchmark. |
| **D** | `mendeley_philegit_100k` (`PhiLegit-100K.csv`) | 99,946 | 75,381 | **5. Deferred / Controlled Derived Benchmark Only** | 100% derived from PhiUSIIL (80.4% overlap) and LegitPhish (33.2% overlap); inherits severe parent biases (100% HTTPS & 99.7% root-only legit; 30.4% IP phish) and `source_dataset`-confounded classes (Cramér's V = 0.5746). Never merge with A or B. |
| **G** | `uci_327_historical` (`Training Dataset.arff`) | 11,055 *(EDA)* | N/A | **3. Historical / Coursework EDA Only** | No raw URL column (30 precomputed 2010–2012 features, 47.1% exact row duplicates). Strictly isolated from WebKnit's URL-only training corpus. |
| **B** | `mendeley_legitphish` (`url_features_extracted1.csv`) | 100,867 | 62,769 | **6. Rejected for Primary Training** | Extreme lexical shortcut collapse (`has_nonroot_path` Cramér's V = 0.9803, `is_https` = 0.9292), 77.04% raw-IP URLHaus malware dominance rather than web phishing, 98.4% undisclosed legitimate overlap with PhiUSIIL, missing label row, and precomputed-feature defects. |
| **F** | `mendeley_phishing_2026` (`dataset2.csv`) | 128,078 | 9,415 | **6. Rejected for Primary Training** | Severe legitimate domain collapse (**only 545 unique registrable domains** for 94,919 legitimate URLs), 14.46% canonical duplicates, failed grouped-split balance (`high_concentration_risk`, 7.94 pp class deviation), scraping quote artifacts, and 99.96% phishing reuse of E2. |

---

## 2. Multi-Criteria Evaluation Matrix

| Criterion | E1 (Mendeley 2024 Comb) | A (PhiUSIIL) | E2 (2024 Phish-Only) | C (URL-Phish V2) | D (PhiLegit-100K) | B (LegitPhish) | F (Mendeley 2026) | G (UCI 327) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Raw URL Availability** | Yes | Yes | Yes | Yes | Yes | Yes | Yes | **No** |
| **Licence (CC BY 4.0)** | Verified | Verified | Verified | Verified | Verified | Verified | Verified | Verified |
| **URL Structural Diversity** | **Strong** (deep paths both classes) | **Weak** (100% root legit) | Moderate (phish only) | Moderate (77% root benign) | **Weak** (99.7% root legit) | **Very Weak** (98.6% root legit; 77% IP phish) | Mixed (deep legit, narrow domains) | N/A |
| **Registrable-Domain Diversity** | **High** (133,561) | **Very High** (175,509) | Moderate (8,932; top-10 = 51.6%) | **High** (90,853; phish top-10 = 43.7%) | High (75,381; derived) | Moderate (62,769) | **Critical Defect** (545 legit domains) | N/A |
| **Label Integrity** | 0 unmapped; 0 internal conflicts | 0 unmapped; 1 internal conflict | 0 unmapped; single class | 0 unmapped; 0 internal conflicts | 0 unmapped; 0 internal conflicts | 1 missing `NaN` label (`65118`) | 0 unmapped; 0 internal conflicts | 0 unmapped |
| **Canonical Duplicate Rate** | **0.06%** | **0.38%** | 2.19% | 1.30% | 0.05% *(52 despite "0" claim)* | 0.35% | **14.46%** (21,644) | 47.09% full-row |
| **Dominant Shortcut Risk** | `is_https` (+93.8 pp) | `is_https` (+51.3 pp) & `root_only` (+27.2 pp) | Single class (89.5% HTTPS) | **Inverted** `is_https` (-56.3 pp) | Inherited A+B (+68.3 pp HTTPS, +55.1 pp root) | `nonroot` (0.98 V), `https` (0.93 V), `ip` (0.74 V) | 545 legit domains & -31.5 pp root | Historical 2012 rules |
| **70/15/15 Grouped Split** | **Feasible** | **Feasible** | N/A (single class) | **Feasible** | **Feasible** | Feasible | **High Concentration Risk** | N/A |

---

## 3. Specific Evaluation of PhiLegit-100K vs. Its Parent Sources

`PhiLegit-100K` (Dataset D) is **more useful as a standalone derived literature benchmark** than combined with its parents (`PhiUSIIL` and `LegitPhish`), for three empirical reasons:
1. **Zero new URL information**: All 100,000 rows derive strictly from `PhiUSIIL` (`80,338` canonical overlap) and `LegitPhish` (`33,191` canonical overlap). Merging it with either parent violates independence and inflates cross-validation metrics.
2. **Compounded parent bias**: Its 50/50 sampling amplifies `PhiUSIIL`'s `100%` root-only HTTPS legitimate bias (`99.71%` root-only, `100.00%` HTTPS legitimate) while injecting `LegitPhish`'s `30.40%` raw-IP malware URLs into the phishing class.
3. **Artificial prevalence**: Forced 50/50 balancing does not reflect real-world web traffic prevalence and introduces strong `source_dataset`-to-label confounding (`Cramér's V = 0.5746`, `NMI = 0.3215`).

---

## 4. Recommended Block 3 Modeling & Evaluation Strategy (Preliminary)

Because **no single public dataset is bias-free**, WebKnit's Block 3 experimental plan should follow a transparent multi-stage ablation rather than relying blindly on one raw pool:

1. **Primary Base Corpus (`E1`) + Scheme-Agnostic Ablation**: Train baseline classifiers on `mendeley_phishing_2024_combined` (449,896 clean unique URLs) both **without** raw `http/https` scheme features and **with** scheme features to measure exactly how much performance is genuine lexical/structural signal versus the legacy HTTPS shortcut.
2. **Modern HTTPS Phishing Augmentation Ablation (`E1 + E2`, deduplicated & domain-grouped)**: Test adding `mendeley_phishing_2024_phishing_only` (53,602 disjoint `89.5%` HTTPS phishing URLs) to `E1` so the training distribution contains substantial HTTPS phishing—preventing classifiers from learning "HTTPS = safe".
3. **Multi-Source Root + Path Robustness Ablation (`E1 + E2 + A`, deduplicated & domain-grouped)**: Evaluate adding `uci_967_phiusiil` (URL + label only, zero webpage columns) to broaden registrable-domain coverage to >300k domains while monitoring false-positive rates on deep legitimate paths.
4. **Mandatory External Generalization Gate (`C: mendeley_url_phish_v2`)**: Hold `URL-Phish V2` completely out of training (excluding any overlapping domains/URLs) as an **independent 2024–2025 external evaluation set**. Any model exploiting an `HTTP == phishing` shortcut will immediately be exposed on `URL-Phish V2` (`64.9%` HTTP benign vs `91.4%` HTTPS phishing).
5. **Historical Statistical ML Coursework Track (`G: uci_327_historical`)**: Keep `UCI 327` strictly separate for historical EDA, PCA/clustering pedagogy, and coursework benchmarking.
