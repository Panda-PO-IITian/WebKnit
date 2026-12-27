# WebKnit — REST API Reference (v1 / Blocks 6–9)

Production runs at https://webknit.vercel.app/api/v1. Batch requests with live checks return HTTP 400 in production. Single scans can request individual live checks. External threat intelligence requires explicit third-party URL sharing consent. The local API can support live batches for development.

- **Base URL (Local Development)**: `http://127.0.0.1:8000`
- **API Version Prefix**: `/api/v1`
- **Interactive OpenAPI Docs**: `/docs` (Swagger UI), `/redoc` (ReDoc), `/openapi.json`
- **Evolution Note**: Core endpoints originated in Block 6 and were extended in Block 7 (`final_assessment`, unified natural-English `explanation`, `recommended_action`, `risk_policy_v1`), Block 8 (opt-in SSRF-hardened `live_checks`, `third_party_url_sharing_consent`, `risk_policy_v2`), and Block 9 (minimal read-only `GET /api/v1/capabilities` for frontend capability discovery). Offline-only analysis remains the strict default (`live_checks.* = false`).

---

## 1. Endpoint Inventory

| Method | Path | Purpose | ML Required? |
| --- | --- | --- | --- |
| `GET` | `/api/v1/health` | Process liveness probe | No |
| `GET` | `/api/v1/ready` | Component readiness probe (`200` ready / `503` not ready) | Checked |
| `GET` | `/api/v1/capabilities` | Read-only, zero-secret server capability & limit discovery for frontend UI (added Block 9) | No |
| `POST` | `/api/v1/scan` | Single URL scan (independent ML + Domain + opt-in Live Security + Block 7/8 `risk_policy_v2` verdict & verbatim explanation) | Partial fallback if unavailable |
| `POST` | `/api/v1/scan/batch` | Bounded batch scan (max `20` offline / max `5` with live checks, order-preserving) | Partial fallback if unavailable |
| `POST` | `/api/v1/domain/analyze` | Standalone Block 5 Domain Intelligence (brand, IDN, hosting) | **No** |
| `GET` | `/api/v1/brands` | Paginated list of active verified organisations (`search`, `category`) | No |
| `GET` | `/api/v1/brands/{brand_id}` | Verified official & product domains for one organisation | No |
| `GET` | `/api/v1/models/current` | Safe metadata & limitations for provisional `random_forest` | Checked (`503` if unavailable) |
| `GET` | `/api/v1/research/overview` | Cross-block research summary | No |
| `GET` | `/api/v1/research/dataset` | Dataset catalog, quality audit & source lineage | No |
| `GET` | `/api/v1/research/models` | Six-model validation, test, external & tuning comparison | No |
| `GET` | `/api/v1/research/metrics` | Calibration, threshold sweeps, subgroup & external metrics (`?model=`) | No |
| `GET` | `/api/v1/research/pca` | PCA research results (research-only, never in live inference) | No |
| `GET` | `/api/v1/research/clustering` | K-Means & DBSCAN clustering results (research-only) | No |
| `GET` | `/api/v1/research/regression` | Separate UCI RT-IoT2022 regression study & port-grouping note | No |
| `GET` | `/api/v1/research/explainability` | Feature importance, feature quality & paginated error samples | No |

---

## 2. Core Scanning & Domain Endpoints

### `POST /api/v1/scan`
- **Use when**: You need both offline Statistical ML evidence (`random_forest`, `url_features_v1`) and independent Block 5 Domain Intelligence for one URL.
- **Accepts**: `{"url": "<non-empty HTTP, HTTPS, or bare host/path URL <= 2048 chars>"}`. Rejects `javascript:`, `data:`, `file:`, `ftp:`, `mailto:`, empty strings, malformed hosts, and overlong strings (`400`).
- **Returns**: `scan_id`, `status` (`success` | `partial_success` | `unavailable` | `invalid_input` | `error`), `submitted_url`, `normalized_url`, `checked_at_utc`, independent `model_evidence` (`predicted_class` `0`/`1`, `predicted_label`, uncalibrated `raw_score`, `score_semantics = "benchmark_relative_uncalibrated_model_score"`, `calibrated_probability = false`, `operating_threshold = 0.4`), independent `domain_evidence`, `timings`, `checks_performed`, `checks_not_performed`, and `metadata`.
- **Does NOT perform**: DNS, RDAP, TLS, HTTP redirects, live HTML fetch, threat-intel lookups, final verdict weighting, or natural-English explanations.

### `POST /api/v1/scan/batch`
- **Use when**: Scanning up to `20` URLs in one synchronous request.
- **Accepts**: `{"urls": ["https://...", ...]}` (`1` to `max_batch_size`, default `20`).
- **Returns**: `batch_id`, aggregate counts (`succeeded_count`, `partial_count`, `failed_count`), `aggregate_processing_ms`, `history_retained = false`, and an order-preserving `items[]` array where each item has its own `scan_id` and isolated `status`/`error_code` so one invalid URL never cancels valid siblings.

### `POST /api/v1/domain/analyze`
- **Use when**: You want offline official-domain matching, lookalike/impersonation detection, UTS #39 IDN analysis, shared-hosting classification, and brand-mention breakdown without invoking the ML classifier (works even if the ML artifact is unavailable).
- **Accepts**: `{"url": "..."}`. Malformed DNS/IDNA hostnames return `200` with `result.analysis_status = "invalid_input"`; empty strings, overlong strings, and forbidden schemes return `400`.

---

## 3. Verified Brand & Model Endpoints

- **`GET /api/v1/brands`**: Query parameters `search` (substring match on name/ID/alias/domain), `category` (e.g., `indian_banking`, `financial_services`), `page` (`>=1`), `page_size` (`1..100`). Returns **active verified organisations only** (`58` in `v1.0.0`); pending review candidates never appear.
- **`GET /api/v1/brands/{brand_id}`**: Returns official and product domains, primary verification sources, dates, `hosts_user_generated_content`, and `verified_domain_does_not_imply_page_safety = true`. Returns `404 NOT_FOUND` for unknown or non-active IDs.
- **`GET /api/v1/models/current`**: Returns active model provenance (`random_forest`, `v1.0.0-block3`), `artifact_integrity_status`, `artifact_sha256_prefix` (16 hex chars, no local file paths), locked threshold (`0.4`), `calibrated_probability = false`, validation/test/external metric snapshots, and explicit disclosure of the `30.35%` external `URL-Phish V2` false-positive rate.

---

## 4. Error Representation

All `4xx`/`5xx` errors return a uniform [`ErrorEnvelope`](../backend/app/schemas/common.py#L77) containing `error.code`, `error.message`, `error.request_id`, `error.timestamp_utc`, and safe `error.details` (zero Python tracebacks or local file paths).
