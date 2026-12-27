# WebKnit — Official Dataset Catalog & Provenance Registry

This document provides the complete provenance record for all seven official dataset publications (eight tabular dataset files) acquired into `data/raw/` during Block 2. Its machine-readable companion is [`data/manifests/dataset_catalog.json`](../data/manifests/dataset_catalog.json), with immutable file hashes tracked in [`data/manifests/dataset_checksums.sha256`](../data/manifests/dataset_checksums.sha256).

> **Immutability & Reproducibility Rule**
>
> All original archives and dataset files inside `data/raw/` are strictly read-only. Re-running `.\.venv\Scripts\python.exe scripts\download_datasets.py` verifies existing local hashes and skips re-downloading unless `--refresh` is explicitly passed.

---

## Summary Overview

| ID | Dataset Name | Provider | DOI | Licence | Raw Size (Download) | Published Rows | Actual Rows | Raw URLs? | Timestamps? |
| --- | --- | --- | --- | --- | --- | ---: | ---: | --- | --- |
| **A** (`uci_967_phiusiil`) | UCI PhiUSIIL Phishing URL Dataset | UCI ML Repo | `10.1016/j.cose.2023.103545` | CC BY 4.0 | 14.66 MiB (zip) / 54.22 MiB (CSV) | 235,795 | 235,795 | Yes (`URL`) | No |
| **B** (`mendeley_legitphish`) | LegitPhish Dataset (v2) | Mendeley Data | `10.17632/hx4m73v2sf.2` | CC BY 4.0 | 8.55 MiB (CSV) | 101,219 *(sum 101,218)* | 101,219 *(1 NaN label)* | Yes (`URL`) | No |
| **C** (`mendeley_url_phish_v2`) | URL-Phish V2 | Mendeley Data | `10.17632/65z9twcx3r.2` | CC BY 4.0 | 14.45 MiB (CSV) | 116,600 | 116,600 | Yes (`url`) | No |
| **D** (`mendeley_philegit_100k`) | PhiLegit-100K (v1) | Mendeley Data | `10.17632/726pyz4j53.1` | CC BY 4.0 | 5.97 MiB (rar) / 111.53 MiB (CSV) | 100,000 | 100,000 | Yes (`URL`) | No |
| **E1** (`mendeley_phishing_2024_combined`) | Mendeley Phishing URL Dataset 2024 — Combined | Mendeley Data | `10.17632/vfszbj9b36.1` | CC BY 4.0 | 30.82 MiB (CSV) | 450,176 | 450,176 | Yes (`url`) | No |
| **E2** (`mendeley_phishing_2024_phishing_only`) | Mendeley Phishing URL Dataset 2024 — Phishing-Only | Mendeley Data | `10.17632/vfszbj9b36.1` | CC BY 4.0 | 4.00 MiB (CSV) | 54,807 | 54,807 | Yes (`url`) | No |
| **F** (`mendeley_phishing_2026`) | Mendeley Phishing URL Dataset (January 2026) | Mendeley Data | `10.17632/3jddhy2f6s.1` | CC BY 4.0 | 10.71 MiB (CSV) | 149,726 | 149,726 | Yes (`URL`) | No |
| **G** (`uci_327_historical`) | UCI Phishing Websites Dataset (Historical) | UCI ML Repo | `10.24432/C51W2X` | CC BY 4.0 | 0.96 MiB (zip) / 0.76 MiB (ARFF) | 11,055 | 11,055 | **No** | No |

**Total raw download volume**: **90.12 MiB** (well within the 500 MiB acquisition budget). All 7 official publications were successfully downloaded and extracted with zero missing or inaccessible sources.

---

## Detailed Provenance Records

### Dataset A — UCI PhiUSIIL Phishing URL Dataset (`uci_967_phiusiil`)
- **Official Source**: https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
- **DOI**: `10.1016/j.cose.2023.103545`
- **Version / Last Updated**: Created `2024`, UCI page updated `Sun May 12 2024`
- **Contributors**: Arvind Prasad, Shalini Chandra
- **Licence**: Creative Commons Attribution 4.0 International (`CC BY 4.0`), verified directly on the UCI dataset page
- **Download Date (UTC)**: `2026-11-19T18:33:59Z`
- **Source Files**: 1 archive (`phiusiil+phishing+url+dataset.zip`, 15,376,007 bytes, SHA-256 `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`) extracting 1 CSV (`PhiUSIIL_Phishing_URL_Dataset.csv`, 56,854,345 bytes, SHA-256 `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`)
- **Record Count**: Published `235,795` | Actual `235,795` (`0` discrepancy)
- **Columns (56)**: `FILENAME`, `URL`, `URLLength`, `Domain`, `DomainLength`, `IsDomainIP`, `TLD`, `URLSimilarityIndex`, `CharContinuationRate`, `TLDLegitimateProb`, `URLCharProb`, `TLDLength`, `NoOfSubDomain`, `HasObfuscation`, `NoOfObfuscatedChar`, `ObfuscationRatio`, `NoOfLettersInURL`, `LetterRatioInURL`, `NoOfDegitsInURL`, `DegitRatioInURL`, `NoOfEqualsInURL`, `NoOfQMarkInURL`, `NoOfAmpersandInURL`, `NoOfOtherSpecialCharsInURL`, `SpacialCharRatioInURL`, `IsHTTPS`, `LineOfCode`, `LargestLineLength`, `HasTitle`, `Title`, `DomainTitleMatchScore`, `URLTitleMatchScore`, `HasFavicon`, `Robots`, `IsResponsive`, `NoOfURLRedirect`, `NoOfSelfRedirect`, `HasDescription`, `NoOfPopup`, `NoOfiFrame`, `HasExternalFormSubmit`, `HasSocialNet`, `HasSubmitButton`, `HasHiddenFields`, `HasPasswordField`, `Bank`, `Pay`, `Crypto`, `HasCopyrightInfo`, `NoOfImage`, `NoOfCSS`, `NoOfJS`, `NoOfSelfRef`, `NoOfEmptyRef`, `NoOfExternalRef`, `label`
- **Label Column & Mapping**: `label` (`1 = legitimate → std 0`, `0 = phishing → std 1`)
- **Raw URLs / Timestamps**: Raw URLs present (`URL`); per-row timestamps absent
- **Reported Sources & Limitations**: Mixes URL features and webpage HTML/DOM features. Only `URL` and `label` enter WebKnit's URL-only pipeline; webpage features are excluded from production URL-only inference. Severe HTTPS and root-domain bias on legitimate URLs is empirically audited in `reports/dataset_audit/DATASET_BIAS_ANALYSIS.md`.

### Dataset B — LegitPhish Dataset (`mendeley_legitphish`)
- **Official Source**: https://data.mendeley.com/datasets/hx4m73v2sf/2
- **DOI**: `10.17632/hx4m73v2sf.2`
- **Version / Publication Date**: Version `2`, published `2025-05-22T07:25:37Z`
- **Contributors**: Rachana Potpelwar, Uday Kulkarni, Jaishri Waghmare (Shri Guru Gobind Singhji Institute of Engineering and Technology)
- **Licence**: `CC BY 4.0` (`http://creativecommons.org/licenses/by/4.0`)
- **Download Date (UTC)**: `2026-11-19T18:34:17Z`
- **Source Files**: 1 CSV (`url_features_extracted1.csv`, 8,963,838 bytes, SHA-256 `8685e7901c3b4e73eb43c106cb166cc932dd14f76960a032c713c2c32f09dbcd`)
- **Record Count**: Published total `101,219` (published class counts `63,678 + 37,540 = 101,218`) | Actual `101,219` (`63,678` phishing + `37,540` legitimate + **`1` missing `NaN` `ClassLabel` at 0-based row `65118`**)
- **Columns (18)**: `URL`, `url_length`, `has_ip_address`, `dot_count`, `https_flag`, `url_entropy`, `token_count`, `subdomain_count`, `query_param_count`, `tld_length`, `path_length`, `has_hyphen_in_domain`, `number_of_digits`, `tld_popularity`, `suspicious_file_extension`, `domain_name_length`, `percentage_numeric_chars`, `ClassLabel`
- **Label Column & Mapping**: `ClassLabel` (`1 = legitimate → std 0`, `0 = phishing → std 1`, `NaN → unmapped/quarantined`)
- **Raw URLs / Timestamps**: Raw URLs present (`URL`); per-row timestamps absent
- **Reported Sources & Limitations**: Published description attributes phishing to URLHaus/scraped sites and legitimate to Wikipedia/Stack Overflow, yet empirical overlap auditing shows massive overlap between LegitPhish legitimate URLs and PhiUSIIL legitimate URLs. Precomputed feature inconsistency also observed (e.g., row `65118` reports `query_param_count = 1` despite having no query string).

### Dataset C — URL-Phish V2 (`mendeley_url_phish_v2`)
- **Official Source**: https://data.mendeley.com/datasets/65z9twcx3r/2
- **DOI**: `10.17632/65z9twcx3r.2`
- **Version / Publication Date**: Version `2`, published `2026-03-09T11:08:26Z`
- **Contributors**: Linh Dam Minh, Hung Tran Cong (Posts and Telecommunications Institute of Technology)
- **Licence**: `CC BY 4.0` (`http://creativecommons.org/licenses/by/4.0`)
- **Download Date (UTC)**: `2026-11-19T18:35:01Z`
- **Source Files**: 1 CSV (`Dataset.csv`, 15,149,338 bytes, SHA-256 `d68b3cd0648dcf9c775347416ad1a8995e8a025921fbe3871ca6158d4db3c3a1`)
- **Record Count**: Published `116,600` (`100,000` benign, `16,600` phishing) | Actual `116,600`
- **Columns (26)**: `url`, `url_len`, `dom`, `dom_len`, `is_ip`, `tld`, `tld_len`, `subdom_cnt`, `letter_cnt`, `digit_cnt`, `special_cnt`, `eq_cnt`, `qm_cnt`, `amp_cnt`, `dot_cnt`, `dash_cnt`, `under_cnt`, `letter_ratio`, `digit_ratio`, `spec_ratio`, `is_https`, `slash_cnt`, `entropy`, `path_len`, `query_len`, `label`
- **Label Column & Mapping**: `label` (`0 = benign → std 0`, `1 = phishing → std 1`)
- **Raw URLs / Timestamps**: Raw URLs present (`url`); per-row timestamps absent (collection window reported as Nov 2024 – Sept 2025 for PhishTank and Sept 2025 snapshot for ROR)
- **Reported Sources & Limitations**: Complete class-by-source separation (Research Organization Registry homepages for benign vs. PhishTank for phishing). Precomputed 22 features are excluded from WebKnit production inference.

### Dataset D — PhiLegit-100K (`mendeley_philegit_100k`)
- **Official Source**: https://data.mendeley.com/datasets/726pyz4j53/1
- **DOI**: `10.17632/726pyz4j53.1`
- **Version / Publication Date**: Version `1`, published `2026-09-22T17:58:44Z`
- **Contributors**: Shakil Mia, Jannatul Jeor Bushra, Marufa Tasnim (Daffodil International University)
- **Licence**: `CC BY 4.0` (with mandatory attribution to both PhiUSIIL and LegitPhish)
- **Download Date (UTC)**: `2026-11-19T18:35:29Z`
- **Source Files**: 1 RAR archive (`PhiLegit-100K.rar`, 6,258,453 bytes, SHA-256 `d95a1419f4b2d1cb98c3ce31fedf7cdabd148f70f42e6ed3de6244366b525558`) extracted cleanly via Windows `bsdtar` (libarchive 3.8.9) into `PhiLegit-100K.csv` (116,949,776 bytes, SHA-256 `66d79283ff485a157c961d3575e60009898c871d48acc74fd9ca689c43ff8ba8`) and `README_PhiLegit-100K.md` (4,525 bytes, SHA-256 `217bd49c2a80d9b5d653ce532511eb18c0fe693acf2bf86c29b90708911773f1`)
- **Record Count**: Published `100,000` (`50,000` legitimate, `50,000` phishing) | Actual `100,000`
- **Columns (4)**: `URL`, `label_legit_1_phish_0`, `source_dataset`, `features_json`
- **Label Column & Mapping**: `label_legit_1_phish_0` (`1 = legitimate → std 0`, `0 = phishing → std 1`)
- **Raw URLs / Timestamps**: Raw URLs present (`URL`); per-row timestamps absent
- **Reported Sources & Limitations**: Strictly a **derived** dataset sampled from PhiUSIIL (Dataset A) and LegitPhish (Dataset B). Must never be merged with its parents.

### Dataset E — Mendeley Phishing URL Dataset (2024) (`mendeley_phishing_2024`)
- **Official Source**: https://data.mendeley.com/datasets/vfszbj9b36/1
- **DOI**: `10.17632/vfszbj9b36.1`
- **Version / Publication Date**: Version `1`, published `2024-04-02T15:43:18Z`
- **Contributors**: Jishnu K S Kaitholikkal, Arthi B (SRM University)
- **Licence**: `CC BY 4.0` (`http://creativecommons.org/licenses/by/4.0`)
- **Download Date (UTC)**: `2026-11-19T18:35:39Z` – `18:36:20Z`
- **Source Files (2 separate CSVs audited independently)**:
  1. `URL dataset.csv` (`mendeley_phishing_2024_combined`): 32,312,600 bytes, SHA-256 `accb2dfbfd3329a8b5cb1b85dcad90314a660c272be755cb45d0f6865014b466`, `450,176` rows, columns `['url', 'type']`, values `{'legitimate': 345738, 'phishing': 104438}`.
  2. `Phishing URLs.csv` (`mendeley_phishing_2024_phishing_only`): 4,196,046 bytes, SHA-256 `00762308b0347c899769487dac35ee0ab0664fd6f2259588ff7151faab776041`, `54,807` rows, columns `['url', 'Type']`, values `{'Phishing': 54807}`.
- **Raw URLs / Timestamps**: Raw URLs present (`url`); per-row timestamps absent
- **Reported Sources & Limitations**: Reports PhishTank, Majestic Million, and other unspecified sources. Both files are from the same DOI and must be audited for overlap against each other and Dataset F.

### Dataset F — Mendeley Phishing URL Dataset (January 2026) (`mendeley_phishing_2026`)
- **Official Source**: https://data.mendeley.com/datasets/3jddhy2f6s/1
- **DOI**: `10.17632/3jddhy2f6s.1`
- **Version / Publication Date**: Version `1`, published `2026-01-09T11:45:36Z`
- **Contributors**: Tandin Wangchuk
- **Licence**: `CC BY 4.0` (`http://creativecommons.org/licenses/by/4.0`)
- **Download Date (UTC)**: `2026-11-19T18:36:33Z`
- **Source Files**: 1 CSV (`dataset2.csv`, 11,234,312 bytes, SHA-256 `fccce1a99282b3cd8a1fe08fa83350fe44f7afc4c8889a6d0a94ef9c4d7897e3`)
- **Record Count**: Published `149,726` (`94,919` legitimate, `54,807` phishing) | Actual `149,726`
- **Columns (2)**: `URL`, `Label`
- **Label Column & Mapping**: `Label` (`0 = legitimate → std 0`, `1 = phishing → std 1`)
- **Raw URLs / Timestamps**: Raw URLs present (`URL`); per-row timestamps absent
- **Reported Sources & Limitations**: Legitimate URLs drawn from Common Crawl (`CC-MAIN-2024-33`, which contains some scraped trailing HTML/JS quote characters), phishing URLs described as PhishTank (`54,807` — audited for overlap with Dataset E's `54,807`-row `Phishing URLs.csv`).

### Dataset G — UCI Phishing Websites Dataset (`uci_327_historical`)
- **Official Source**: https://archive.ics.uci.edu/dataset/327/phishing+websites
- **DOI**: `10.24432/C51W2X`
- **Version / Last Updated**: Created `2012`, UCI page updated `Tue Mar 05 2024`
- **Contributors**: Rami Mohammad, Lee McCluskey (with Fadi Thabtah on the accompanying feature specification)
- **Licence**: `CC BY 4.0`, verified directly on the UCI dataset page
- **Download Date (UTC)**: `2026-11-19T18:36:38Z`
- **Source Files**: 1 archive (`phishing+websites.zip`, 1,011,184 bytes, SHA-256 `514f582cb44cba17251baf1d59f64cddff16efa2b644d091ce8d2a1e8d492940`) extracting:
  - `Training Dataset.arff` (800,920 bytes, SHA-256 `3bcf93b1612306537ee2737751f1bac185b2a77886ab376644c3bf0c7f7cb3e6`) — `11,055` rows, 31 columns (`Result`: `1 = legitimate [6,157]`, `-1 = phishing [4,898]`)
  - `.old.arff` (170,897 bytes, SHA-256 `18841a0b7f3bd1e63e2897dca7ae7e75c6ed9ebcc1d9925cbbb3964754c19b51`) — `2,456` older historical subset rows
  - `Phishing Websites Features.docx` (38,995 bytes, SHA-256 `f6f9326f45659a7b5ef947fa744cec2c379dbea17de56d34436312407faca43c`) — feature encoding specification
- **Raw URLs / Timestamps**: **No raw URLs**; no per-row timestamps (historical 2010–2012 collection).
- **Role**: Strictly preserved as a separate historical EDA & Statistical ML coursework dataset; never merged into WebKnit's URL-only training corpus.
