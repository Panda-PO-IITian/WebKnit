# WebKnit — Domain Intelligence Service Architecture (Block 5)

- **Package Location**: [`backend/app/services/domain_intelligence/`](../backend/app/services/domain_intelligence/)
- **Analyzer Version**: `1.0.0`
- **Registry Versions**: `verified_brands.json` `v1.0.0` (`58` organisations, `101` domains) | `shared_hosting_providers.json` `v1.0.0` (`20` providers, `25` hosted suffixes)
- **Operating Mode**: **Strictly offline** (zero DNS, RDAP/WHOIS, HTTP, redirects, TLS, HTML, or external API calls).
- **Verdict Boundary**: Produces **structured domain, brand, IDN, and shared-hosting evidence only** — never produces a final phishing verdict, combined risk score, or natural-English scan explanation (reserved for Blocks 6–8).

---

## 1. Architectural Role in WebKnit

WebKnit intentionally separates **statistical URL pattern modeling** (Blocks 3–4, `url_features_v1`) from **independent domain identity and brand verification** (Block 5):

1. **Independence from ML**: Domain intelligence never reads or alters ML model predictions, feature schemas, or decision thresholds.
2. **Reuse of Block 2 Utilities**: Destination hostname parsing delegates directly to `ml.data.url_normalization.normalize_url` and `ml.data.domain_extraction.extract_domain_info`, guaranteeing identical authority parsing while leaving Block 2's offline ICANN-only PSL configuration (`include_psl_private_domains=False`) completely untouched.
3. **Zero FastAPI Coupling**: `DomainIntelligenceService` and `analyze_url()` depend exclusively on Pydantic v2 models and standard Python / `idna` / `tldextract` utilities, allowing seamless integration into Block 6 FastAPI routes and Block 7 evidence synthesis.

---

## 2. Modular Package Design (12 Focused Modules)

| Module | Single Responsibility |
| --- | --- |
| [`__init__.py`](../backend/app/services/domain_intelligence/__init__.py) | Public package exports (`DomainIntelligenceService`, `analyze_url`, response/status enums). |
| [`schemas.py`](../backend/app/services/domain_intelligence/schemas.py) | Pydantic v2 validation schemas for static registries and structured service responses (`extra="forbid"`). |
| [`domain_parser.py`](../backend/app/services/domain_intelligence/domain_parser.py) | Reuses Block 2 `normalize_url` while preserving verbatim raw authority hostname and extracting deceptive `@` `userinfo`. |
| [`hostname_normalizer.py`](../backend/app/services/domain_intelligence/hostname_normalizer.py) | IDNA 2008 / UTS #46 normalization via `idna 3.20`, producing both ASCII A-labels and Unicode U-labels while catching malformed Punycode. |
| [`brand_registry.py`](../backend/app/services/domain_intelligence/brand_registry.py) | Cached (`@lru_cache`) one-time loader & validator for `verified_brands.json` and `shared_hosting_providers.json` with pre-indexed O(1) lookup tables. |
| [`official_domain_matcher.py`](../backend/app/services/domain_intelligence/official_domain_matcher.py) | Exact hostname and strict dot-boundary subdomain matcher enforcing `match_policy` (`exact_only`, `exact_and_www`, `exact_and_verified_subdomains`). |
| [`shared_hosting_detector.py`](../backend/app/services/domain_intelligence/shared_hosting_detector.py) | Separate multi-tenant suffix and regional regex detector distinguishing official provider roots, user-controlled tenants, verified org domains, and custom domains. |
| [`idn_analyzer.py`](../backend/app/services/domain_intelligence/idn_analyzer.py) | Offline Unicode 16.0.0 UAX #24 script analysis and UTS #39 confusable skeleton comparison (strictly for comparison; never alters displayed `unicode_hostname`). |
| [`brand_mention_detector.py`](../backend/app/services/domain_intelligence/brand_mention_detector.py) | Component-separated brand mention detector (`userinfo`, `hostname`, `path`, `query`) ensuring path/query mentions never trigger standalone impersonation. |
| [`typosquatting_detector.py`](../backend/app/services/domain_intelligence/typosquatting_detector.py) | Bounded Damerau-Levenshtein (OSA), ASCII leet-substitution, hyphen-splitting, deceptive subdomain, and security-keyword impersonation detector with short-alias and generic-word safeguards. |
| [`evidence_builder.py`](../backend/app/services/domain_intelligence/evidence_builder.py) | Deterministic assembler producing a single validated `DomainIntelligenceResponse` with atomic `EvidenceItem` records and `contains_final_verdict=False`. |
| [`service.py`](../backend/app/services/domain_intelligence/service.py) | High-level `DomainIntelligenceService` orchestrator and cached `analyze_url()` entry point. |

---

## 3. Execution Flow & Performance Design

```text
raw_url
  │
  ▼
domain_parser.parse_url_context()          # Reuses Block 2 normalize_url; extracts raw host & '@' userinfo
  │
  ▼
hostname_normalizer.normalize_hostname()   # IDNA 2008/UTS #46 via idna 3.20 (A-label + U-label + validation)
  │
  ├──► official_domain_matcher             # O(1) exact lookup + strict dot-boundary parent walk (handles .bank.in)
  │         │
  │         └── [Short-circuit: if VERIFIED, skips all fuzzy lookalike & confusable loops (~0.13 ms/URL)]
  │
  ├──► shared_hosting_detector             # Separate multi-tenant suffix/regex engine (20 providers, 25 suffixes)
  ├──► idn_analyzer                        # Unicode 16.0.0 UAX #24 scripts + UTS #39 confusable skeletons
  ├──► brand_mention_detector              # Separate userinfo / hostname / path / query token scans
  └──► typosquatting_detector              # Bounded OSA edit distance + leet + structural impersonation
  │
  ▼
evidence_builder.build_domain_intelligence_response()  # Pydantic-validated structured evidence (no verdict)
```

### Critical PSL Observation: India's `.bank.in` Zone
Under RBI Circular `RBI/2025-26/28` (April 22, 2025), Indian commercial banks migrated to exclusive `.bank.in` domains (e.g., `sbi.bank.in`, `hdfc.bank.in`). Because `tldextract 5.4.0`'s bundled ICANN PSL snapshot predates `.bank.in` inclusion and parses `sbi.bank.in` with `registrable_domain = "bank.in"`, WebKnit:
- Preserves `ml/data/domain_extraction.py` unmodified (zero impact on Block 2/3/4 splits).
- Matches official domains via **exact full-hostname and strict dot-boundary parent walks** (`onlinesbi.sbi.bank.in` → `sbi.bank.in`), ensuring `sbi.bank.in` and `hdfc.bank.in` never collide under `bank.in`.
- Extracts the organisation label (`sbi`, `hdfc`) cleanly inside `brand_registry.py` and `typosquatting_detector.py`.

---

## 4. Core Result Semantics & Safety Caveats

- **Verified Official Domain ≠ Safe Page**: `official_domain.verified_domain_does_not_imply_page_safety` is always `True`. Many verified domains (e.g., `github.com`, `google.com`, `dropbox.com`, `canva.com`, `adobe.com`) host user-generated content (`hosts_user_generated_content = True`).
- **Lookalike / Impersonation ≠ Confirmed Phishing**: Every lookalike or impersonation finding returns `status = "inconclusive"` and `evidence_category = "possible_brand_lookalike"` or `"possible_brand_impersonation"`.
- **Shared-Hosting Tenant ≠ Malicious**: Detecting `alice.github.io` or `example.pages.dev` records `content_trust = "untrusted_user_controlled"` without declaring the hosted page either legitimate or malicious.
