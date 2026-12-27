# WebKnit — URL Feature Dictionary (`url_features_v1`)

Complete specification of all **36 engineered URL features** in canonical column order (`ml/features/feature_schema.py`), plus explicitly excluded candidate features.

---

## 1. Group A — URL Length & Structure (10 Features)

| # | Feature Name | Dtype | Range | Definition & Extraction Logic | Missing Behavior | Why It Helps | Known Limitations & Bias Risk |
| ---: | --- | --- | --- | --- | --- | --- | --- |
| 1 | `url_length` | `int32` | `[0, ∞)` | `len(body)` — scheme-stripped URL body length (excluding `http://` or `https://`) | `0` | Phishing often appends long tokens/paths/subdomains; scheme stripping prevents linear `is_https` reconstruction | Legitimate e-commerce/tracking URLs can be long; moderate root-only source sensitivity |
| 2 | `hostname_length` | `int32` | `[0, ∞)` | `len(parsed.hostname)` — lowercase IDNA hostname length | `0` | Brand-spoofing hosts & cloud subdomains are often long | Legitimate institutional/CDN hosts can be long; low-moderate bias |
| 3 | `path_length` | `int32` | `[0, ∞)` | `len(parsed.path)` — raw path length excluding query/fragment | `0` | Phishing kits often embed hashed directories/PHP paths | Legitimate articles/docs have long paths; mitigated by E1 deep-path mix |
| 4 | `query_length` | `int32` | `[0, ∞)` | `len(parsed.query)` — raw query string length | `0` | Encoded emails, redirect targets, and session tokens | Legitimate search/SSO URLs also carry long queries; moderate bias |
| 5 | `fragment_length` | `int32` | `[0, ∞)` | `len(parsed.fragment)` — raw `#fragment` length | `0` | Phishing frequently passes base64 victim emails after `#` | Legitimate SPA routes & doc anchors use fragments; low bias |
| 6 | `path_segment_count` | `int32` | `[0, ∞)` | Count of non-empty `/`-separated path segments | `0` | Compromised CMS paths often have nested segments | Deep legitimate apps & wikis also have many segments; moderate bias |
| 7 | `hostname_label_count` | `int32` | `[0, ∞)` | Count of `.`-separated DNS labels (`0` for IP literals) | `0` | Subdomain brand stacking inflates label counts | Multi-part public suffixes add 1 label; low bias |
| 8 | `subdomain_count` | `int32` | `[0, ∞)` | PSL-aware subdomain label count preceding `registrable_domain` | `0` | Accurately isolates genuine subdomain nesting across `.co.uk`/`.org.in` | Enterprise SaaS portals can have 2+ subdomains; low bias |
| 9 | `query_param_count` | `int32` | `[0, ∞)` | Count of `&`/`;`-delimited query parameters | `0` | Redirect/tracking phishing links stack parameters | Search & e-commerce filters also carry many params; moderate bias |
| 10 | `path_to_url_ratio` | `float32` | `[0, 1]` | `min(1.0, path_length / max(len(body), 1))` | `0.0` | Captures relative path vs authority proportion invariant to protocol scheme | Sensitive to root-only vs deep-crawl balance; moderate bias |

---

## 2. Group B — Character-Based Features (10 Features, Computed on Scheme-Stripped URL Body)

| # | Feature Name | Dtype | Range | Definition & Extraction Logic | Missing Behavior | Why It Helps | Known Limitations & Bias Risk |
| ---: | --- | --- | --- | --- | --- | --- | --- |
| 11 | `url_digit_count` | `int32` | `[0, ∞)` | ASCII digit count in scheme-stripped URL body | `0` | Generated domains, IPs, and hashed paths contain many digits | News dates, SKUs, and wiki IDs also contain digits; low bias |
| 12 | `hostname_digit_count` | `int32` | `[0, ∞)` | ASCII digit count inside normalized hostname | `0` | Disposable phishing/cloud subdomains embed random digits | Numbered benign hosts (`s3`, `w2`) contain digits; low bias |
| 13 | `url_digit_ratio` | `float32` | `[0, 1]` | `url_digit_count / max(len(body), 1)` | `0.0` | Length-normalized digit density | Short numeric path IDs can raise ratio; low bias |
| 14 | `hostname_digit_ratio` | `float32` | `[0, 1]` | `hostname_digit_count / max(hostname_length, 1)` | `0.0` | Strongly highlights raw IPv4 and DGA hostnames | Numeric brand names (`360.cn`) have non-zero ratio; low bias |
| 15 | `url_hyphen_count` | `int32` | `[0, ∞)` | Count of `-` in scheme-stripped body | `0` | Captures hyphenated brand spoofing and slug structure | Legitimate SEO article slugs use many path hyphens; low-moderate bias |
| 16 | `url_dot_count` | `int32` | `[0, ∞)` | Count of `.` in scheme-stripped body | `0` | Captures deep subdomains, fake domains in paths, and IPv4s | Versioned paths, extensions, and multi-part TLDs add dots; low bias |
| 17 | `special_char_count` | `int32` | `[0, ∞)` | Count of `@`, `-`, `_`, `?`, `=`, `&`, `%`, `~`, `+` in body | `0` | Complex redirects and obfuscation accumulate punctuation | Dynamic web apps & search URLs use punctuation; low-moderate bias |
| 18 | `at_symbol_count` | `int32` | `[0, ∞)` | Count of `@` in scheme-stripped body | `0` | Detects userinfo authority spoofing or embedded victim emails | Legitimate social profile URLs (`/@handle`) use `@`; low bias (sparse) |
| 19 | `double_slash_in_path` | `int32` | `{0, 1}` | `1` if `//` occurs in `path` or `query` else `0` | `0` | Signals open redirects or embedded secondary URLs | Archive URLs and OAuth callbacks also contain `//`; low bias |
| 20 | `percent_encoded_count` | `int32` | `[0, ∞)` | Count of valid `%[0-9a-fA-F]{2}` sequences in body | `0` | Detects URL obfuscation and encoded redirect parameters | Non-Latin Wikipedia/international URLs legitimately use `%XX`; low bias |

---

## 3. Group C — Hostname & Domain Features (10 Features)

| # | Feature Name | Dtype | Range | Definition & Extraction Logic | Missing Behavior | Why It Helps | Known Limitations & Bias Risk |
| ---: | --- | --- | --- | --- | --- | --- | --- |
| 21 | `is_ip_host` | `int32` | `{0, 1}` | `1` if hostname is IPv4 or IPv6 literal else `0` | `0` | Consumer benign sites rarely serve directly via raw IP | Admin/dev endpoints can use IPs; low bias after excluding LegitPhish |
| 22 | `is_punycode` | `int32` | `{0, 1}` | `1` if IDNA `xn--` label or non-ASCII host else `0` | `0` | Captures internationalized homograph spoofing | Legitimate non-English IDNs trigger this flag; sparse |
| 23 | `hostname_hyphen_count` | `int32` | `[0, ∞)` | Count of `-` inside normalized hostname | `0` | Brand-lookalike domains heavily join tokens with hyphens | Legitimate European/cloud hosts also use hyphens; low bias |
| 24 | `max_hostname_label_length` | `int32` | `[0, ∞)` | Maximum character length of any `.`-delimited DNS label | `0` | Detects concatenated spoofing labels & random cloud prefixes | Descriptive legitimate domains/buckets can be long; low bias |
| 25 | `avg_hostname_label_length` | `float32` | `[0, ∞)` | Mean length across DNS labels in hostname | `0.0` | Summarizes hostname label compactness vs verbosity | Short `www`/ccTLDs lower mean; low bias |
| 26 | `hostname_entropy` | `float32` | `[0, 8]` | Shannon character entropy (bits) of `parsed.hostname` | `0.0` | Random/DGA phishing hosts have higher entropy | Long varied legitimate domains also have high entropy; low bias |
| 27 | `url_entropy` | `float32` | `[0, 8]` | Shannon character entropy (bits) of scheme-stripped body | `0.0` | High on random tokens, base64 payloads, and obfuscated paths | Google Docs/AWS presigned URLs also have high entropy; scheme excluded |
| 28 | `has_explicit_port` | `int32` | `{0, 1}` | `1` if explicit `:port` exists in authority else `0` | `0` | Compromised hosts often run phishing kits on non-standard ports | Dev/enterprise services may expose explicit ports; sparse |
| 29 | `public_suffix_length` | `int32` | `[0, ∞)` | Character length of offline PSL public suffix (`0` for IP) | `0` | Distinguishes short standard TLDs vs longer generic/multi-part suffixes | Many legitimate sites use long gTLDs/ccTLDs; far less brittle than one-hot TLDs |
| 30 | `registrable_domain_length` | `int32` | `[0, ∞)` | Character length of PSL `registrable_domain` (`eTLD+1` or IP) | `0` | Isolates apex domain length from subdomain stuffing | Long legitimate organization names also have large values; low bias |

---

## 4. Group D — URL-Pattern Indicators (6 Features)

| # | Feature Name | Dtype | Range | Definition & Extraction Logic | Missing Behavior | Why It Helps | Known Limitations & Bias Risk |
| ---: | --- | --- | --- | --- | --- | --- | --- |
| 31 | `suspicious_keyword_count` | `int32` | `[0, 19]` | Distinct hits in `SUSPICIOUS_URL_KEYWORDS` across host+path+query | `0` | Phishing often combines multiple account/security tokens | Legitimate login/support pages also contain 1–2 tokens; never decisive alone |
| 32 | `suspicious_keyword_in_host` | `int32` | `[0, 19]` | Distinct hits in `SUSPICIOUS_URL_KEYWORDS` inside hostname only | `0` | Security/login tokens inside disposable hostnames are far rarer on benign sites | Legitimate SSO subdomains (`accounts.*`, `login.*`) trigger count = 1 |
| 33 | `is_known_shortener` | `int32` | `{0, 1}` | `1` if `registrable_domain` is in documented 30-domain `KNOWN_URL_SHORTENERS` list | `0` | Attackers use shorteners to conceal final phishing domains | Legitimate marketing/social links also use shorteners; never decisive alone |
| 34 | `has_hex_or_long_encoded_run` | `int32` | `{0, 1}` | `1` if `percent_encoded_count >= 3` or `>=16`-char hex run in host/path | `0` | Flags IPFS CIDs, hex obfuscation, and heavy encoding | Commit hashes, UUIDs, and non-Latin paths can match; low bias |
| 35 | `subdomain_to_host_ratio` | `float32` | `[0, 1]` | `min(1.0, len(subdomain) / max(hostname_length, 1))` | `0.0` | Distinguishes benign `www.` from heavy subdomain stuffing | Cloud-hosted benign apps can have elevated ratios; low bias |
| 36 | `has_brand_like_subdomain_depth` | `int32` | `{0, 1}` | `1` if `subdomain_count >= 2` and `hostname_length >= 25` and `hostname_hyphen_count >= 1` | `0` | Captures nested hyphenated spoofing subdomains | Some legitimate AWS/Azure/university hosts match; low bias |

### Maintained Pattern Vocabularies
- **`SUSPICIOUS_URL_KEYWORDS` (19 tokens)**: `account`, `auth`, `banking`, `billing`, `cmd`, `confirm`, `ebayisapi`, `login`, `password`, `recover`, `secure`, `signin`, `support`, `update`, `verify`, `wallet`, `webscr`, `wp-admin`, `wp-includes`.
- **`KNOWN_URL_SHORTENERS` (30 registrable domains)**: `adf.ly`, `bc.vc`, `bit.do`, `bit.ly`, `bl.ink`, `buff.ly`, `clck.ru`, `cutt.ly`, `dub.sh`, `goo.gl`, `han.gl`, `is.gd`, `lnkd.in`, `mcaf.ee`, `ow.ly`, `qr.ae`, `rb.gy`, `rebrand.ly`, `rotf.lol`, `s.id`, `short.io`, `shorturl.at`, `t.co`, `t.ly`, `tiny.cc`, `tinyurl.com`, `tr.im`, `urlz.fr`, `v.gd`, `x.co`.

---

## 5. Explicitly Excluded Candidate & Metadata Features

| Excluded Feature(s) | Category | Reason Excluded |
| --- | --- | --- |
| `is_https`, raw URI `scheme` | Collection-bias shortcut | Polarity reverses across corpora (`+93.8 pp` in E1 vs `−56.3 pp` in external URL-Phish V2); audited in `FEATURE_QUALITY_REPORT.md` and excluded from `url_features_v1`. |
| `dataset_id`, `contributing_datasets`, `source_provenance` | Target leakage / metadata | Unavailable at inference time and leaks per-source prevalence; reserved strictly for subgroup auditing. |
| `original_record_id` | Collection-order leakage | Encodes raw file row ordering. |
| PhiUSIIL webpage HTML/DOM columns | Inference-unavailable | Block 3 model is strictly URL-only and offline. |
| Third-party precomputed URL columns | Inconsistency / bugs | Non-reproducible across sources (e.g., LegitPhish `query_param_count=1` bug). |
