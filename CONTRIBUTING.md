# Contributing to WebKnit

Start with the [local setup](README.md#getting-started). Use a separate branch and keep each pull request focused on one change. Include the tests you ran and screenshots for changes to the scanner or dashboard.

## Before a pull request

1. Run the [test commands](README.md#tests) with offline defaults. Mock network providers in tests.
2. Use reserved example addresses. Keep real URLs, environment files, scan history, local datasets and credentials out of commits and screenshots.
3. Keep notebook outputs cleared. Review regenerated dashboard files for raw addresses or identifying information before staging them.
4. Preserve the active model and its threshold when testing alternatives. Document the split, feature order, threshold selection, false alarms and missed phishing cases. Never fit or tune on the external benchmark.

Only load model files from a trusted checkout. A checksum verifies file identity against a trusted manifest. It cannot establish trust in an unknown source. To check the bundled files on Linux, run `sha256sum --check MODEL_CHECKSUMS.sha256` at the project root.

## Private research inputs

The public checkout supports inference and dashboard exploration. Full training and notebook reproduction require the original research workspace. To run the optional data checks in a separate private copy, restore the original inputs under `data/raw/`, `data/interim/`, `data/processed/`, `data/sample/`, `data/manifests/splits/*.parquet` and `research/regression_lab/data/`. Do not replace public anonymised results with the original error files.

Report sensitive issues privately to the maintainers. Do not post real credentials or private URLs in a public issue.
