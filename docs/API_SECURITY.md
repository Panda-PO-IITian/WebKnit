# WebKnit — Backend API Security & Privacy Controls (Blocks 6–8)

- **API Hardening Modules (Block 6)**: [`config.py`](../backend/app/core/config.py), [`security.py`](../backend/app/core/security.py), [`logging.py`](../backend/app/core/logging.py), [`exceptions.py`](../backend/app/core/exceptions.py), [`main.py`](../backend/app/main.py)
- **SSRF & Live-Check Boundary (Block 8)**: [`backend/app/security/`](../backend/app/security/), [`backend/app/services/live_security/`](../backend/app/services/live_security/)

---

## 1. Strict Offline Default & Opt-In Live Security Boundary

- **Default Offline Guarantee**: Every live check flag (`dns`, `rdap`, `tls`, `redirect_analysis`, `live_page_inspection`, `threat_intelligence`) defaults to `false` both in `Settings` and in every API scan request. Default `/api/v1/scan` and `/api/v1/scan/batch` requests execute **zero outbound network activity**, proven by socket-monkeypatch security tests in `tests/security/test_backend_api_security.py`, `tests/integration/test_block7_scan_integration.py`, and `tests/integration/test_block8_live_policy_v2_integration.py`.
- **SSRF & DNS-Rebinding Defense (Block 8)**: When opt-in live checks are explicitly enabled in both configuration and request payload, every outbound check routes through `backend/app/security/` enforcing global-only IPv4/IPv6 validation, internal/metadata hostname blocking, three-way URL parser agreement, port `{80, 443}` allowlist, absolute-FQDN `dnspython` mixed-answer rejection, connection-level IP-pinned TCP transport (`PinnedNetworkBackend`), `proxy=None` proxy-env bypass, manual hop-by-hop redirects (max `5`), and streaming wire (`512 KiB`) / incremental decompression (`1 MiB`) caps. See [destination policy](../backend/app/security/destination_policy.py) and [network transport](../backend/app/security/pinned_transport.py).
- **Third-Party Sharing Consent & Privacy Gate**: External threat-intelligence lookups additionally require `third_party_url_sharing_consent = true` and automatically withhold URLs containing sensitive tokens, passwords, session IDs, JWTs, or emails. See [`THIRD_PARTY_DATA_SHARING.md`](THIRD_PARTY_DATA_SHARING.md).

---

## 2. Request Validation & Resource Guardrails

| Guardrail | Default Setting | Enforcement Mechanism |
| --- | --- | --- |
| Maximum HTTP request body | `65,536` bytes (`64 KiB`) | `MaxBodySizeMiddleware` checks both `Content-Length` and streamed body bytes → HTTP `413 RESOURCE_LIMIT_EXCEEDED`. |
| Maximum URL length | `2,048` characters | `validate_submitted_url()` & `validate_domain_analyze_input()` → HTTP `400 URL_TOO_LONG`. |
| Allowed URI schemes | `http`, `https` (plus bare host/path offline) | Rejects `javascript:`, `data:`, `file:`, `ftp:`, `gopher:`, `ws:`, `wss:`, `mailto:`, `about:`, `tel:`, `vbscript:` → HTTP `400 UNSUPPORTED_SCHEME`. |
| Maximum offline batch size | `20` URLs per request | Enforced inside `ScanService.scan_batch()` → HTTP `400 RESOURCE_LIMIT_EXCEEDED`. |
| Maximum live-enabled batch size | `5` URLs per request (`WEBKNIT_LIVE_MAX_BATCH_SIZE`) | Automatically enforced when any `live_checks` flag is `true` → HTTP `400 RESOURCE_LIMIT_EXCEEDED`. |
| Live-check per-request concurrency | `2` worker threads (`WEBKNIT_LIVE_CHECK_CONCURRENCY`) | Bounded `ThreadPoolExecutor` + hard `10s` scan timeout. |
| Strict Pydantic schemas | `extra="forbid"` | Unexpected/injected JSON fields rejected with HTTP `422 INVALID_REQUEST`. |
| Security response headers | Always applied | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, plus `Cache-Control: no-store` on `/api/v1/scan*` and `/api/v1/domain/*`. |
| Trusted hosts | `127.0.0.1, localhost, testserver` | `TrustedHostMiddleware` via `WEBKNIT_ALLOWED_HOSTS`. |

---

## 3. CORS Policy

- Configured strictly via `WEBKNIT_CORS_ORIGINS` (default local Vite dev origins `http://localhost:5173`, `http://127.0.0.1:5173`; `allow_credentials=False`; methods limited to `GET`, `POST`, `OPTIONS`).
- In `WEBKNIT_ENV=production`, Pydantic Settings programmatically **blocks** wildcard `"*"` CORS origins, `debug=True`, and `log_raw_urls=True`.

---

## 4. Privacy-Preserving Logging, Zero Retention & Secret Protection

- **No Raw URL Logging**: `RequestLoggingMiddleware` logs route path only (never query strings or bodies), and `ScanService` uses `sanitize_hostname_for_log()` to log only the destination hostname alongside `scan_id`, verdict, live-check count, and latency.
- **Zero Server-Side Scan & HTML Persistence**: Neither single scans, batch scans, nor fetched static HTML bodies are written to disk or database (`history_retained = false`, `raw_html_retained = false`).
- **Zero Secret or Filesystem Exposure**: All provider keys (`WEBKNIT_PHISHTANK_API_KEY`, `WEBKNIT_URLHAUS_AUTH_KEY`, `WEBKNIT_GOOGLE_WEBRISK_API_KEY`) carry `repr=False`, are never returned in `/health`, `/ready`, `/models/current`, `/research/*`, `/openapi.json`, error envelopes, or logs, and are verified by automated non-leakage tests.
- **Read-Only Model, Brand & Research Surface**: No public endpoints exist for dataset uploads, model uploads, retraining, threshold edits, or registry modification.

---

## 5. Deployment-Level Caveats (Explicitly Outside Application Code)

- **Process-Local Rate Limiter**: `InMemoryRateLimitMiddleware` (`120` requests / `60s`) is process-local to one Uvicorn worker. Multi-worker production deployments require a reverse-proxy or shared distributed rate limiter.
- **Infrastructure Egress Controls**: Production hosts enabling `WEBKNIT_ENABLE_ACTIVE_CHECKS=true` must additionally configure OS/cloud egress firewalls, isolated egress networking, and cloud metadata IMDSv2 hop limits at the infrastructure layer.
