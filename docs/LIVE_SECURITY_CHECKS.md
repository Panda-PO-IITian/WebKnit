# WebKnit — Opt-In Live Security Checks Overview (Block 8)

- **Orchestrator**: [`backend/app/services/live_security/orchestrator.py`](../backend/app/services/live_security/orchestrator.py)
- **Schemas & Limits**: [`schemas.py`](../backend/app/services/live_security/schemas.py), [`timeout_policy.py`](../backend/app/services/live_security/timeout_policy.py), [`cache.py`](../backend/app/services/live_security/cache.py)
- **API Integration**: [`scan_service.py`](../backend/app/services/scan_service.py), [`scan.py`](../backend/app/api/v1/endpoints/scan.py)

---

## 1. Opt-In Request Contract & Safe Defaults

Every live check defaults to `false` both in server configuration (`.env.example` / `Settings`) and in API request bodies (`URLScanRequest` and `BatchURLScanRequest`):

```json
{
  "url": "https://example.com/",
  "live_checks": {
    "dns": false,
    "rdap": false,
    "tls": false,
    "redirect_analysis": false,
    "live_page_inspection": false,
    "threat_intelligence": false
  },
  "third_party_url_sharing_consent": false
}
```

When all `live_checks` flags remain `false` (the default), `ScanService` skips `LiveSecurityOrchestrator` completely, executes **zero outbound network activity**, preserves `metadata.offline_analysis = true`, and keeps Block 7 golden explanations byte-for-byte consistent.

---

## 2. The Six Live Security Checks

| Check Flag | Service Module | Default State | External Network Target | Policy Role under `risk_policy_v2` |
| --- | --- | --- | --- | --- |
| `dns` | `dns_service.py` | Off | System DNS resolver (absolute FQDN) | Neutral context + SSRF guard (never escalates alone) |
| `rdap` | `rdap_service.py` | Off | Official IANA RDAP bootstrap + HTTPS RDAP registry | Contextual age/registration metadata (age alone never escalates) |
| `tls` | `tls_service.py` | Off | IP-pinned TCP port `443` + SNI | Valid = low reassuring with HTTPS caveat; cert failures = concerning |
| `redirect_analysis` | `redirect_service.py` | Off | IP-pinned manual HTTP/HTTPS (max 5 hops) | Cross-domain = neutral context; HTTPS downgrade / blocked target / loop = concerning |
| `live_page_inspection` | `html_inspection_service.py` | Off (`WEBKNIT_ENABLE_HTML_INSPECTION=false`) | IP-pinned single GET (`512 KiB` wire / `1 MiB` decomp) | Same-domain login form = neutral; external password-posting form = concerning |
| `threat_intelligence` | `threat_intelligence/service.py` | Off (`WEBKNIT_THREAT_INTEL_ENABLED=false` + consent) | Configured read-only provider HTTPS APIs | Fresh, verified exact-URL match unlocks `likely_malicious` |

---

## 3. Concurrency, Timeouts, Batch Caps & Privacy Caching

| Control | Default Value | Rationale |
| --- | --- | --- |
| `WEBKNIT_DNS_QUERY_TIMEOUT_SECONDS` | `2.0s` | Prevents hung UDP/TCP DNS queries |
| `WEBKNIT_DNS_TOTAL_TIMEOUT_SECONDS` | `4.0s` | Total A/AAAA/NS/MX/TXT/CAA budget |
| `WEBKNIT_RDAP_TIMEOUT_SECONDS` | `4.0s` | Bounds registry HTTPS latency |
| `WEBKNIT_TLS_TIMEOUT_SECONDS` | `3.0s` | Bounds TCP:443 + TLS handshake |
| `WEBKNIT_HTTP_REQUEST_TIMEOUT_SECONDS` | `4.0s` | Per-hop HTTP timeout |
| `WEBKNIT_THREAT_INTEL_TIMEOUT_SECONDS` | `4.0s` | Per-provider API lookup timeout |
| `WEBKNIT_SCAN_TIMEOUT_SECONDS` | `10.0s` | Hard aggregate wall-clock cap across live checks |
| `WEBKNIT_LIVE_CHECK_CONCURRENCY` | `2` | Bounded `ThreadPoolExecutor` per scan |
| `WEBKNIT_MAX_BATCH_SIZE` (offline) | `20` | Preserves Block 6/7 offline batch contract |
| `WEBKNIT_LIVE_MAX_BATCH_SIZE` (live) | `5` | Prevents outbound fan-out abuse when any live flag is `true` |

- **Request Deduplication**: If both `live_page_inspection=true` and `redirect_analysis=true` are requested, `LiveSecurityOrchestrator` runs one shared IP-pinned redirect+HTML fetch and derives `RedirectCheckResult` from the same chain.
- **Privacy-Safe Caching (`BoundedTTLCache`)**: Strictly in-memory LRU+TTL (`max_entries=512`), keyed by SHA-256 digests (`hash_cache_key`) rather than plaintext URLs. Never caches raw HTML bodies or raw sensitive query URLs.
