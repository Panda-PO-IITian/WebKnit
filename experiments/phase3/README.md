# Phase 3 · Generalisation to unseen domains

**Decision — retain the original Random Forest for now.** Neither experimental model consistently improved both false alarms and phishing detection across the two evaluation sets. The project remains an academic demonstration.

## What changed across datasets?

Only 270 of 302,547 legitimate training URLs had zero subdomains (0.09%). In the external evaluation that share rose to 17,071 of 83,023 (20.56%). The original classifier flagged 16,888 of those 17,071 addresses. That subgroup alone accounts for about two thirds of the 25,196 external false alarms. The remaining 65,952 legitimate URLs produced another 8,308 false alarms.

The phishing share also fell from 34.47% on the internal test to 6.55% externally. This makes precision especially sensitive to false alarms. Changes in prevalence alone cannot explain the increase in false positive rate. A missing www prefix and zero subdomains are different properties.

## Experiment

We retained the 36 features and domain-grouped split. The control uses histogram-based gradient boosting on 463,898 original training rows. The candidate uses the same algorithm plus 50,000 training examples sampled with seed 42 from both classes together, removing the leading www label and copying the original label. These edits simulate a change in URL format. They do not verify that two hostnames serve the same content. No websites were contacted to label examples.

We selected the highest phishing F1 on 134,831 validation rows over thresholds 0.01 through 0.99, requiring recall within one percentage point of baseline recall or better. The original threshold stayed at 0.40. We also compared a common 0.40 cutoff for sensitivity. Scores from different classifiers can have different meanings at the same cutoff.

| Model | Threshold | Internal F1 | External accuracy | External F1 | External recall | False alarms | Missed phishing |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Original | 0.40 | 91.87% | 71.35% | 30.39% | 95.51% | 25,196 | 261 |
| Control | 0.36 | 92.29% | 69.91% | 29.55% | 96.36% | 26,517 | 212 |
| Augmented | 0.31 | 90.93% | 71.77% | 30.50% | 94.60% | 24,763 | 314 |
| Control, fixed | 0.40 | 92.37% | 71.19% | 30.41% | 96.11% | 25,365 | 226 |
| Augmented, fixed | 0.40 | 90.74% | 79.58% | 37.01% | 91.63% | 17,657 | 487 |

Internal test size was 133,478. External URL-Phish V2 included 88,840 rows after excluding overlapping domains and URL fingerprints. The baseline matched the original confusion matrices exactly. Results describe classifiers alone. The scanner also applies decision rules.

At 0.31 the augmented model removed 3,044 false alarms on zero-subdomain addresses but added 2,611 elsewhere. At 0.40 it produced 7,539 fewer false alarms overall but missed 226 additional phishing URLs. On 10,000 synthetic validation variants the augmented model at 0.31 cut the original false positive rate from 81.98% to 30.60%, while recall fell from 98.14% to 69.80%. These synthetic labels are approximate.

The external results were already known and informed the hypothesis. No external examples were used for fitting or threshold selection. A fresh, independently labelled benchmark is needed before promoting a replacement. Prioritise real examples of legitimate domains with varied host structures and phishing URLs from distinct sources.

## Reproduction

Use Python 3.12 and the root research requirements. From the project root run `python -m pytest experiments/phase3` to check model hashes, feature order, candidate inference and recorded metrics. The experimental models are separate from the application registry.

To retrain, use a disposable private copy with the original split manifest, both original feature caches under `data/processed/features/` and the original `data/processed/candidate_datasets/mendeley_url_phish_v2.parquet`. Run `python -m experiments.phase3.evaluate` from the root. This overwrites the experimental models and results in that copy. Use only trusted local model files.

[results.json](results.json) records thresholds, feature order, checksums and aggregate counts. The zero group uses subdomain_count equal to zero. The other group contains all remaining rows. The synthetic split is a diagnostic derived from validation only.
