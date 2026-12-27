# WebKnit — URL Feature Engineering Architecture

- **Feature Schema Version**: `url_features_v1`
- **Total Production Features**: `36` numerical features across 4 conceptual groups (A–D)
- **Canonical Implementation**: [`ml/features/url_extractor.py`](../ml/features/url_extractor.py) + [`ml/features/feature_schema.py`](../ml/features/feature_schema.py) + [`ml/features/feature_validation.py`](../ml/features/feature_validation.py)
- **Network / DNS Dependency**: **Zero** (100% offline, strictly local inert URL parsing reusing Block 2's `ml.data.url_normalization` and `ml.data.domain_extraction`).

---

## 1. Single-Source-of-Truth Design Principle

WebKnit enforces **one exact Python feature extraction pathway** shared across:
1. Offline corpus feature caching (`data/processed/features/`),
2. Cross-validation, training, and validation (`ml/training/train_models.py`),
3. Held-out test and external benchmark evaluation,
4. Future single-URL and batch runtime inference (`ml/inference/prediction.py`).

No separate inference-time extractor, duplicate regex parser, or third-party precomputed feature column is permitted. Automated parity tests in [`tests/ml/test_feature_extraction_and_schema.py`](../tests/ml/test_feature_extraction_and_schema.py) verify bit-for-bit equality between single-URL (`extract_url_feature_vector`), dictionary (`extract_url_features`), and batch DataFrame (`extract_features_dataframe`) outputs.

---

## 2. Feature Groups Overview

| Group | Features | Core Signals Captured |
| --- | ---: | --- |
| **A. URL Length & Structure** | 10 | Total URL, hostname, path, query, and fragment lengths; path segments; hostname labels; PSL-verified subdomains; query parameter count; path-to-URL ratio. |
| **B. Character-Based Features** *(scheme-stripped body)* | 10 | Total and hostname digits + ratios; hyphens; dots; structural punctuation (`@ - _ ? = & % ~ +`); `@` count; double-slash in path/query; `%XX` hex-encoded octets. |
| **C. Hostname & Domain Features** | 10 | IPv4/IPv6 host indicator; IDNA/Punycode indicator; hostname hyphens; max & mean DNS label lengths; hostname & scheme-stripped URL Shannon entropy; explicit port; PSL public-suffix length; PSL registrable-domain length. |
| **D. URL-Pattern Indicators** | 6 | Bounded count of sensitive lexical tokens (`SUSPICIOUS_URL_KEYWORDS`) in full URL and specifically inside hostname; documented known URL shortener match (`KNOWN_URL_SHORTENERS`, 30 domains); hex/long-encoded obfuscation run; subdomain-to-host ratio; composite long-hyphenated nested subdomain indicator. |

---

## 3. Anti-Bias & Anti-Leakage Engineering Controls

1. **Strict Scheme-Invariance Across All 36 Features**:
   - Block 2 proved raw `http://` vs. `https://` scheme is a severe collection-source shortcut whose polarity reverses between `E1` (`+93.8 pp`) and `URL-Phish V2` (`−56.3 pp`).
   - During initial Block 3 pre-training diagnostics, keeping `url_length = len(raw_url.strip())` (which includes `https://` [8 chars] vs `http://` [7 chars]) still allowed linear models to reconstruct `is_https` mathematically through the residual `url_length - (hostname_length + path_length + query_length + fragment_length)`!
   - Therefore, raw `is_https` / `scheme` is **excluded** from `url_features_v1`, AND **all 36 features**—including `url_length`, `path_to_url_ratio`, all Group B character counts, and `url_entropy`—are computed strictly on the **scheme-stripped URL body** (`authority + path + query + fragment`). Automated unit tests assert bit-for-bit equality across all 36 features for identical `http://` and `https://` URLs.
2. **No Single-Keyword Phishing Decisions**:
   - Tokens such as `login`, `account`, `secure`, and `verify` occur routinely on legitimate websites (banks, universities, SaaS portals). They are represented solely as bounded count features (`suspicious_keyword_count` and `suspicious_keyword_in_host`) alongside 34 structural/hostname features so no single keyword can independently force a phishing verdict.
3. **Offline Public Suffix List Awareness**:
   - `subdomain_count`, `public_suffix_length`, `registrable_domain_length`, `subdomain_to_host_ratio`, and `is_known_shortener` all rely on `tldextract 5.4.0` using its bundled offline snapshot (`include_psl_private_domains=False`), accurately handling multi-part suffixes such as `.co.uk`, `.org.in`, and `.gov.in`.
4. **Strict Exclusion of Target Leakage & Unreliable Columns**:
   - Excluded permanently from model inputs: `is_https`, `dataset_id`, `contributing_datasets`, `source_provenance`, `original_record_id`, PhiUSIIL webpage DOM/HTML features, and all third-party precomputed URL feature columns.

---

## 4. Schema Validation Contract

Every feature DataFrame passes [`validate_feature_dataframe`](../ml/features/feature_validation.py) prior to training, caching, or batch inference, checking:
- Exact column presence (zero missing, zero unexpected extra columns),
- Exact canonical column ordering (`FEATURE_NAMES`),
- Numeric dtypes (`int32` / `float32`),
- Zero `NaN` and zero `±Inf` values,
- Strict domain bounds (non-negative lengths/counts, `[0.0, 1.0]` ratios, `[0.0, 8.0]` bit entropies, `{0, 1}` binary flags).
