# WebKnit — Known Model Limitations & Generalization Risks (Block 3)

This document records every empirically verified limitation of WebKnit's Block 3 URL-only Statistical Machine Learning models so that downstream engineering stages (Blocks 4–12), faculty reviewers, and end users never over-trust raw URL classification scores.

---

## 1. Bare-Apex (`www.`-Prefix) Covariate Shift — Critical External Finding

- **Observed Fact**: In the Block-2-approved training corpus (`E1 + E2 + A`, `train n = 463,898`), **`99.91%`** of legitimate URLs include a subdomain (overwhelmingly `www.`, leaving only **`0.09%`** bare apex legitimate domains with `subdomain_count == 0`), whereas **`41.76%`** of phishing URLs are bare apex domains (`subdomain_count == 0`).
- **Model Consequence**: Tree-based models leaned heavily on this real-but-curated pattern (`subdomain_to_host_ratio` accounts for a **`0.2026`** validation PR-AUC permutation drop in Random Forest and **`51.34%`** of Decision Tree Gini importance).
- **External Benchmark Impact (`URL-Phish V2`, `88,840` unseen-domain URLs)**: Because **`20.56%`** of `URL-Phish V2`'s unseen legitimate URLs are bare apex domains (**228×** higher than in training) and `78.66%` are short root paths (mean length `21.02` vs `40.98`), every model except under-recalling Gaussian NB suffered elevated false-positive rates (`24.16%`–`33.05%`, Random Forest `30.35%`) despite preserving strong rank separation (Random Forest external **ROC-AUC = `0.9167`**, Recall = `95.51%`).
- **Implication for Future Work**:
  - In Block 3, models were **NOT** re-tuned after viewing test/external metrics (obeying strict evaluation integrity).
  - For future training-corpus versions (`webknit_url_corpus_v2`), legitimate training data MUST be augmented with verified bare-apex legitimate URLs (stripping `www.` variants or sampling modern apex-first legitimate corpora) so URL-only models become invariant to optional `www.` prefixes just as Block 3 made them invariant to `http://` vs `https://`.

---

## 2. Structural Ceiling of URL-Only Detection (Living-Off-Trusted-Sites & Short Root Phishing)

Because Block 3 classifiers inspect **only the inert URL string** (no DNS, RDAP, TLS, redirect chain, or webpage DOM):
1. **Short Clean Root Phishing (`80.57%` of Test False Negatives)**:
   - On held-out test, **`4,015` of `4,983`** Random Forest false negatives (`80.57%`) are short URLs (`< 35` characters), heavily concentrated in `uci_967_phiusiil` (`3,607` FNs) and single-URL domains (`Recall = 66.67%` vs `96.07%` on multi-URL domains).
   - A newly registered short domain such as `hxxps://www.serviziofatturazioneit.com/` carries zero lexical anomalies and can only be caught with domain-age/RDAP, TLS certificate, threat-intelligence, or brand-impersonation evidence in Blocks 5–8.
2. **Living-Off-Trusted-Sites (LOTS) Cloud Abuse**:
   - In validation, **`949`** missed phishing URLs were hosted on `new.express.adobe.com/webpage/...` and **`310`** on `repl.co`; in test, **`38`** were on `amazonaws.com` and **`15`** on `wpenginepowered.com`.
   - Structurally, these URLs are indistinguishable from legitimate cloud web apps; content/reputation inspection or platform-specific telemetry is required.
3. **Multi-Tenant User Subdomains & Legitimate Cloud/Edu/Gov Hosts (`47.04%` of Test False Positives)**:
   - Nearly half of held-out test false positives (`1,072 / 2,279`) were legitimate URLs with long or nested subdomains (`blogspot.com`: `246`, `tripod.com`: `116`, `nsw.gov.au`: `36`, `delhi.gov.in`, `columbia.edu`, `berkeley.edu`) or long query/search links (`amazon.com`: `157`, `lexisnexis.com`: `93`).
   - Non-traditional gTLDs (`tld_other_gtld`, `n = 4,629`) experienced a **`27.03%`** FPR (`143 / 529` benign non-traditional gTLDs misclassified).

---

## 3. Prevalence Shift & Uncalibrated Score Semantics

- **Benchmark vs. Live Base Rate**: The approved training corpus has **`34.78%`** phishing prevalence (validation `34.15%`, test `34.47%`). Live consumer web traffic typically exhibits `< 0.1%`–`1%` phishing prevalence.
- **Bayes' Rule Precision Collapse**: Even a `2.61%` FPR at `89.17%` recall produces `94.74%` precision at `34.5%` prevalence, **but would produce only ~`3.3%` precision at `0.1%` live prevalence** if deployed as a standalone binary alert! (We already observed this mathematically on `URL-Phish V2` at `6.55%` prevalence.)
- **No Auto-Calibration**: Raw model scores are deliberately preserved uncalibrated; downstream WebKnit verdict logic (Block 7) must treat the ML score as **one bounded lexical risk signal** (`0.0–1.0` benchmark risk score), never as a calibrated real-world probability.
- **LinearSVC Margins**: `svm` (`LinearSVC`) outputs signed hyperplane distances (`-inf` to `+inf`, locked threshold `-0.31969`), which are **not** probabilities and cannot be compared numerically against `predict_proba` outputs without explicit mapping.

---

## 4. Source Label Noise & Dual-Class Shared Hosting

- **Upstream Public Feed Noise**: Manual inspection of high-confidence test false negatives revealed occasional mislabeled or noisy scraping artifacts in public source feeds (e.g., `E1` phishing-labeled news/forum articles such as `www.natlawreview.com/article/...` or newline-concatenated URLs like `one.jdfslfdsgy.biz/...\nwww.eastlondonnews.com/...`). Following Block 2 rules, raw labels were never silently altered or cherry-picked.
- **Shared-Hosting Dual-Class Domains**: Block 2 identified `401` domains (mostly shared platforms like `blogspot.com`, `github.io`, `weebly.com`, `adobe.com`) hosting both legitimate and phishing pages. Strict domain-grouped splitting prevented leakage across splits, while causing cluster-level variance in bootstrap CIs (e.g., Random Forest test F1 95% CI `[0.8837, 0.9407]`, Decision Tree test FPR 95% CI `[0.0304, 0.1796]`).

---

## 5. Algorithm-Specific & Hardware Resource Limitations

- **KNN (`40,000`-Row Subset)**: Due to the `7.33 GB` RAM / 4-core Ryzen 3 laptop ceiling, KNN was restricted to a deterministic domain-grouped `40,000`-row training subset (`8.62%` of training rows, `24,519` domains), still incurred `85.16 ms / 1k URLs` batch latency, and showed the largest overfitting gap (`+0.1264`).
- **SVM Scope**: Nonlinear RBF/polynomial kernel SVMs were intentionally omitted due to $O(n^2)$–$O(n^3)$ memory/runtime infeasibility on `463,898` rows; linear-kernel `LinearSVC(dual=False)` was used as the primary full-data SVM model.
- **Random Forest Footprint & Single-URL Latency**: At `26.13 MiB` compressed and `34.52 ms/URL` single-URL latency (caused largely by `n_jobs=4` joblib thread-dispatch overhead on 1-row inputs; single-threaded prediction is faster and batch throughput is `5.92 ms / 1k URLs`), Random Forest is substantially heavier than Logistic Regression (`1.85 KiB`, `0.34 ms/URL`) or Decision Tree (`96 KiB`, `0.17 ms/URL`).
- **Insufficient Rare Subgroups**: `punycode_host` (`n = 47 < 100`, all phishing), `ip_host` (`n = 795`, all phishing), `E2` (`n = 10,014`, all phishing), and `http_or_other` (`3` legitimate vs `25,266` phishing on test) lack adequate two-class representation for stable two-class subgroup metrics.
