# WebKnit — Third-Party URL Sharing & Privacy Policy (Block 8)

- **Privacy Gate Implementation**: [`backend/app/services/live_security/threat_intelligence/privacy_gate.py`](../backend/app/services/live_security/threat_intelligence/privacy_gate.py)
- **Verification**: [`tests/unit/test_live_security_services_and_providers.py`](../tests/unit/test_live_security_services_and_providers.py)

---

## 1. Core Privacy Principle

User-submitted URLs frequently contain private authentication tokens, password-reset keys, OAuth authorization codes, session identifiers, JWTs, email addresses, or private document links. Transmitting such URLs silently to external threat-intelligence services would constitute a privacy leak.

WebKnit enforces **three independent barriers** before any submitted URL can ever reach a third-party provider:

1. **Server Opt-In**: `WEBKNIT_THREAT_INTEL_ENABLED=true` AND individual provider `*_ENABLED=true` with valid backend-only credentials.
2. **Explicit Per-Request Consent**: The request MUST explicitly include BOTH `live_checks.threat_intelligence = true` AND `third_party_url_sharing_consent = true`. Enabling generic live checks (`dns`, `tls`, `rdap`, etc.) **never** implies third-party URL sharing consent.
3. **Automatic Sensitive-Parameter Privacy Gate**: Even when consent is granted, `evaluate_third_party_privacy_gate()` inspects the URL for sensitive credentials and query parameters before any provider is contacted.

---

## 2. Sensitive Parameters Withheld Automatically

External sharing is aborted with `status = "privacy_skipped_sensitive_url"` whenever the URL contains:
- Embedded `@` userinfo credentials (`https://user:pass@host/...`).
- Sensitive query parameter names (exact or substring match): `token`, `access_token`, `refresh_token`, `id_token`, `auth_token`, `csrf`, `xsrf`, `session`, `sessionid`, `sid`, `phpsessid`, `jsessionid`, `password`, `passwd`, `pwd`, `pass`, `secret`, `api_key`, `apikey`, `key`, `auth`, `authorization`, `bearer`, `jwt`, `email`, `mail`, `reset`, `otp`, `pin`, `ssn`, `code`, `signature`, `sig`, `x-amz-security-token`, `x-amz-signature`, `x-amz-credential`.
- Sensitive query parameter values matching JWT structures (`eyJ... . ... . ...`) or email addresses (`user@domain.tld`).

**No Silent Stripping**: WebKnit never silently removes query parameters and pretends it performed an exact-URL lookup. It withholds the external lookup honestly, records `THREAT_INTEL_PRIVACY_SKIPPED_SENSITIVE_URL`, and explains why in plain English. URL fragments (`#...`) are stripped locally because HTTP clients never transmit fragments over the wire.

---

## 3. Data-Sharing Transparency & Zero Secret Exposure

- Every `URLScanResponse` explicitly populates `metadata.external_providers_contacted` (empty `[]` whenever offline, disabled, unconsented, or privacy-skipped).
- API keys (`WEBKNIT_PHISHTANK_API_KEY`, `WEBKNIT_URLHAUS_AUTH_KEY`, `WEBKNIT_GOOGLE_WEBRISK_API_KEY`) are marked `repr=False` in `Settings`, transmitted strictly in HTTPS headers (`Auth-Key`, `X-Goog-Api-Key`) or POST form body (PhishTank) — never in URL query strings, never logged, and never exposed in `/health`, `/ready`, `/openapi.json`, or error envelopes.
- In-memory caches use SHA-256 hashed keys (`hash_cache_key`) and never retain raw HTML or plaintext URLs containing sensitive tokens.
