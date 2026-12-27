# WebKnit

WebKnit checks URLs for phishing indicators and explains which signals contributed to the result. It combines a Random Forest classifier with domain and brand verification. A research dashboard lets you compare six classifiers and inspect anonymised mistakes. The [PCA and clustering experiments](https://webknit.vercel.app/research#pca-clustering) explore feature compression, K-Means and DBSCAN separately from live predictions.

[Live scanner](https://webknit.vercel.app/) · [Research dashboard](https://webknit.vercel.app/research) · [Deployment guide](docs/DEPLOYMENT.md)

[Getting started](#getting-started) · [Evaluation](#evaluation) · [Model card](docs/MODEL_CARD.md) · [API reference](docs/API_REFERENCE.md) · [Contributing](CONTRIBUTING.md)

![WebKnit scanner with Standard Scan and Advanced Scan controls](docs/images/scanner.png)

## Choosing a scan

| Mode | What it checks | Network behaviour |
| --- | --- | --- |
| Standard Scan | 36 URL features, domain structure and brand matches | The WebKnit API analyses the address offline |
| Advanced Scan | Standard analysis plus your choice of six optional checks | Each selected check can make network requests |
| Batch Scan | Multiple addresses in one submission | Uses offline analysis for every address |

Press Enter for a Standard Scan. Open **Advanced Scan** to choose individual checks, then press **Run Advanced Scan**. Advanced Scan assumes HTTPS for bare hostnames. Choices reset after submission.

- DNS sends the hostname to a resolver. RDAP queries registration information for the registrable domain.
- TLS contacts the host to examine its certificate. Redirect and static page checks request the address and may follow redirects. The page check reads limited HTML without executing scripts.
- External threat intelligence requires separate consent to check the hostname with Cloudflare Security DNS. This filters domains associated with malware or phishing and cannot assess a specific page. Sensitive parameters can block sharing. Provider limits and timeouts can cause partial results.

The API receives the submitted URL in every mode. Avoid private hostnames and addresses containing credentials, personal information or tokens. A missing result does not establish safety.

## Getting started

Use Python 3.12, Node.js 24 and npm. The trained models and dashboard summaries are included. No API key or training dataset is required.

```sh
git clone https://github.com/Panda-PO-IITian/WebKnit.git
cd WebKnit
python -m venv .venv
```

Activate the environment with `source .venv/bin/activate` on macOS or Linux, or `.\.venv\Scripts\Activate.ps1` in Windows PowerShell.

```sh
python -m pip install -r requirements.txt
npm --prefix frontend ci
```

For local development with only domain lookups, copy the root `.env.example` to `.env` before starting the API. If you already have a configuration, set `WEBKNIT_ENABLE_DOMAIN_LOOKUPS=true` and leave the active website, HTML and threat intelligence switches disabled. Without configuration, the local API defaults to offline scans. For the six-check deployment configuration, use the ASGI entry point `api.index:app` on localhost.

Start the API in the activated environment.

```sh
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

In a second terminal, run `npm --prefix frontend run dev` from the project root. Open the [scanner](http://127.0.0.1:5173/) and check [API readiness](http://127.0.0.1:8000/api/v1/ready). Windows users can also use `START_WEBKNIT.bat` and `STOP_WEBKNIT.bat` after installation.

## Evaluation

The active classifier uses a threshold of **0.40**. The team grouped URLs by registrable domain to separate training, validation and test data. These metrics describe the classifier alone. The application also applies [decision rules](docs/RISK_DECISION_POLICY.md).

| Evaluation | URLs | Accuracy | Phishing F1 | False positive rate |
| --- | ---: | ---: | ---: | ---: |
| Internal held-out test | 133,478 | 94.56% | 91.87% | 2.61% |
| Independent URL-Phish V2 benchmark | 88,840 | 71.35% | 30.39% | 30.35% |

The external benchmark contained many more legitimate addresses without a subdomain. The model flagged 25,196 of 83,023 legitimate URLs in that evaluation. Treat warnings as reasons to investigate. A low score cannot guarantee safety.

The [model comparison study](experiments/phase3/README.md) evaluates two alternative models. Both remain separate from the active scanner. See [limitations](docs/MODEL_LIMITATIONS.md) and the [feature dictionary](docs/FEATURE_DICTIONARY.md).

## Research dashboard

![WebKnit research overview with model, dataset and domain metrics](docs/images/research.png)

Open [model comparisons](http://127.0.0.1:5173/research#models) to review the internal validation and test results. Select a model to inspect errors and thresholds. Each section has a bookmarkable address. The [dataset catalogue](docs/DATASET_CATALOG.md) records sources, licences and attribution.

| Directory | Contents |
| --- | --- |
| `backend/` | FastAPI endpoints, domain checks and explanations |
| `frontend/` | React, TypeScript and Vite scanner and dashboard |
| `ml/` and `artifacts/` | Feature extraction, training, inference and saved models |
| `data/` and `research/` | Registries, manifests, metrics and anonymised error examples |
| `notebooks/` and `experiments/` | Ten notebooks with cleared outputs and separate model experiments |
| `tests/` | Python unit, integration, data and security tests |

## Tests

In a clean checkout without a local `.env`, activate the virtual environment and run the following commands.

```sh
python -m pip install -r requirements-research.txt
python -m pytest -q tests experiments/phase3
npm --prefix frontend test -- --maxWorkers=2
npm --prefix frontend run build
```

Four checks require private research inputs and skip when those files are absent. See [contributing](CONTRIBUTING.md) for details. GitHub Actions checks model hashes, runs both test suites and builds the frontend on pushes to main and on pull requests.

## Team

WebKnit is a three-member Statistical Machine Learning project at Bennett University.

- [Jayant Chaudhary](https://github.com/Panda-PO-IITian)
- [Divesh Kumar Dubey](https://github.com/Divesh-Kumar01)
- Rishabh Kumar
