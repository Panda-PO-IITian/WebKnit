# WebKnit — Backend Architecture (Block 6)

- **Framework**: FastAPI (`0.165.0`) + Uvicorn (`0.54.0`) + Pydantic v2 (`2.14.4`) + Pydantic Settings (`2.16.3`)
- **Entry Point**: [`backend/app/main.py`](../backend/app/main.py) (`create_app()` factory + module-level `app`)
- **API Prefix**: `/api/v1`
- **Operating Mode**: **Strictly offline** (`offline_analysis = true`, `contains_final_verdict = false`). Zero DNS, RDAP/WHOIS, TLS, redirect, or live page fetches occur in Block 6.

---

## 1. Layered Package Layout

```text
backend/
├── __init__.py
└── app/
    ├── __init__.py
    ├── main.py                      # Application factory, OpenAPI config, middleware stack
    ├── api/v1/
    │   ├── router.py                # Central /api/v1 router
    │   └── endpoints/
    │       ├── health.py            # GET /api/v1/health, GET /api/v1/ready
    │       ├── scan.py              # POST /api/v1/scan, POST /api/v1/scan/batch
    │       ├── domain.py            # POST /api/v1/domain/analyze
    │       ├── brands.py            # GET /api/v1/brands, GET /api/v1/brands/{brand_id}
    │       ├── models.py            # GET /api/v1/models/current
    │       └── research.py          # 8 read-only /api/v1/research/* endpoints
    ├── core/
    │   ├── config.py                # Pydantic Settings + central PROJECT_ROOT path helper
    │   ├── exceptions.py            # Canonical ErrorCode enum + leak-proof exception handlers
    │   ├── lifespan.py              # Controlled single-load startup/shutdown lifecycle
    │   ├── logging.py               # Privacy-safe structured logging + X-Request-ID middleware
    │   └── security.py              # MaxBodySize, SecurityHeaders, process-local rate limiter
    ├── dependencies/
    │   ├── services.py              # FastAPI Depends() service container accessors
    │   └── validation.py            # Reusable input/scheme guardrails
    ├── schemas/
    │   ├── common.py                # ComponentStatus, ScanExecutionStatus, Health/Readiness, ErrorEnvelope
    │   ├── scan.py                  # Single & batch scan contracts (independent ML + Domain evidence)
    │   ├── domain.py                # Standalone domain-only analysis contract
    │   ├── brands.py                # Public verified brand registry pagination & detail contracts
    │   ├── models.py                # Provisional model metadata contract (no filesystem paths)
    │   └── research.py              # 8 typed read-only Researcher Dashboard response schemas
    └── services/
        ├── inference_service.py     # Single-load SHA-256 verified wrapper over ml/inference/
        ├── domain_service.py        # Adapter over untouched Block 5 domain_intelligence/ package
        ├── scan_service.py          # Offline scan orchestrator preserving evidence independence
        ├── research_service.py      # Cached read-only loader for Blocks 2–5 JSON/CSV outputs
        └── domain_intelligence/     # Unmodified Block 5 12-module domain-intelligence engine
```

---

## 2. Startup Lifecycle & Dependency Flow

During FastAPI's `lifespan` startup (`backend/app/core/lifespan.py`), services initialize deterministically in sequence and attach to `app.state.container`:

1. **Central Configuration (`Settings`)**: Loads environment variables with prefix `WEBKNIT_` (and optional `.env`), enforces production guardrails (no `debug=True`, no wildcard CORS, no raw URL logging, locked to `random_forest`), and resolves all paths relative to `PROJECT_ROOT`.
2. **`InferenceService.initialize()`**: Validates `model_registry.json`, confirms `random_forest` has role `provisional_production_candidate`, verifies the binary's SHA-256 against BOTH `model_registry.json` and `random_forest_metadata.json`, validates the 36-feature `url_features_v1` contract, and loads `model.joblib` **strictly once** (`load_count == 1`). Never silently falls back to Logistic Regression, KNN, Naive Bayes, or any experimental model.
3. **`DomainService.initialize()`**: Validates and warms Block 5's `verified_brands.json` (`58` orgs, `101` domains), `shared_hosting_providers.json` (`20` providers), and Unicode `16.0.0` UTS #39 / UAX #24 security tables once in memory.
4. **`ResearchService.initialize()`**: Validates availability of all `23` precomputed JSON/CSV artifacts from Blocks 2–5 and primes the in-memory JSON cache without touching raw Parquet files or notebooks.
5. **`ScanService`**: Composes `InferenceService` and `DomainService` as strictly independent evidence providers.

### Graceful Partial-Availability Behaviour
- If the ML artifact is missing or fails SHA-256 verification, startup does **not** crash the server: `/api/v1/health` reports `200 healthy`, `/api/v1/ready` reports `503 not_ready` (`ml_model.ready = false`), `/api/v1/models/current` reports `503` with the exact `artifact_integrity_status`, **`/api/v1/domain/analyze` continues operating normally**, and `/api/v1/scan` returns `status = "partial_success"` with `model_evidence.status = "unavailable"` (never fabricated scores).

---

## 3. Local Development Startup (Windows PowerShell 5.1)

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
```

Interactive OpenAPI documentation is available at `http://127.0.0.1:8000/docs` and `http://127.0.0.1:8000/redoc`. Root-level coordinated launchers (`start.ps1`, `stop.ps1`) are intentionally deferred to Block 11.
