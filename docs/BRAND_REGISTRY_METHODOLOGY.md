# WebKnit — Brand Registry Methodology & Governance (Block 5)

- **Active Canonical Registry**: [`data/registry/verified_brands.json`](../data/registry/verified_brands.json) (`v1.0.0`, `58` organisations, `101` verified official domains)
- **Non-Active Review Queue**: [`data/registry/brand_candidates_review.json`](../data/registry/brand_candidates_review.json) (`12` pending domains, `4` unverified candidate organisations, `8` rejected multi-tenant suffixes)
- **Audit Changelog**: [`data/registry/CHANGELOG.md`](../data/registry/CHANGELOG.md)

---

## 1. Strict Primary-Source Verification Policy

Every domain admitted to `data/registry/verified_brands.json` MUST be independently verified against an authoritative primary source. WebKnit strictly prohibits adding a domain merely because:
- It appears in search engine results or third-party blocklists/allowlists.
- It serves a valid HTTPS/TLS certificate.
- Its string contains an organisation's name or redirects to a familiar site.
- A language model or legacy registry suggests it is official.

### Permitted Primary Evidence Categories
1. **Official Corporate Legal & Security Hubs** (Terms of Service, Privacy Policy, Trust Centers, Fraud Awareness pages).
2. **Official Product & Enterprise Documentation** (e.g., Microsoft Learn M365 endpoints, GitHub Docs, Apple Legal, AWS Terms).
3. **Regulatory Directories & Central Bank Mandates** (e.g., Reserve Bank of India Circular `RBI/2025-26/28` mandating `.bank.in` migration through IDRBT/NIXI, and RBI Banklinks directory).
4. **Official Government Portals** (`.gov.in` portals for UIDAI and DigiLocker operated by Government of India / MeitY).

---

## 2. Lifecycle Statuses & Separation Rules

| Status | Permitted in `verified_brands.json`? | Produces Official-Domain Match? | Purpose |
| --- | --- | --- | --- |
| `verified` | **Yes (Exclusive)** | **Yes** | Primary-source verified active official domain. |
| `pending_review` | **No** (Pydantic rejects) | **Never** | Auxiliary/shortlink/legacy domains awaiting standalone scoping or legal review. |
| `unverified` | **No** (Pydantic rejects) | **Never** | Future candidate organisations not yet audited against primary sources. |
| `deprecated` | **No** (Pydantic rejects) | **Never** | Multi-tenant suffixes or retired domains excluded from brand trust. |

`BrandRegistryDocument` in [`schemas.py`](../backend/app/services/domain_intelligence/schemas.py) programmatically rejects any non-`verified` status, duplicate `brand_id`, duplicate `hostname`, wildcard (`*`), non-HTTPS `official_url`/`source_url`, or invalid date ordering at load time.

---

## 3. Product Grouping & Scope Distinctions

- **Sensible Parent Grouping**: Related product domains owned by a single institutional parent are grouped under one canonical organisation record rather than duplicated:
  - **NPCI (`npci`)** groups `npci.org.in` (primary), `bhimupi.org.in` (product), and `rupay.co.in` (product).
  - **Meta (`meta`)** groups `meta.com` (corporate), `facebook.com`, `instagram.com`, `whatsapp.com`, and `threads.net` (products).
  - **Google (`google`)** groups `google.com`, `about.google`, `gmail.com`, and `youtube.com`.
  - **Microsoft (`microsoft`)** groups `microsoft.com`, `microsoftonline.com`, `live.com`, `outlook.com`, `office.com`, and `cloud.microsoft`.
  - **Valve / Steam (`valve_steam`)** groups `steampowered.com`, `steamcommunity.com`, and `valvesoftware.com`.
  - **Indian Commercial Banks (12 entries)** each explicitly record both their RBI-mandated `.bank.in` `primary` domain and their established `legacy_official` / `banking_portal` domain.
- **Explicit Domain Roles**: Every domain entry records `domain_role` (`primary`, `corporate`, `product`, `regional`, `banking_portal`, `legacy_official`, `government_portal`), `region_scope` (`global`, `india`, `us`), `ownership_scope`, and `match_policy`.
- **No Broad Wildcards**: Only three explicit boundary policies exist: `exact_only`, `exact_and_www` (e.g., `paypal.me`), and `exact_and_verified_subdomains`.
- **Multi-Tenant Exclusion**: Customer hosting namespaces (`github.io`, `blogspot.com`, `web.app`, `firebaseapp.com`, `appspot.com`, `s3.amazonaws.com`, `cloudfront.net`, `azurewebsites.net`) are explicitly rejected from `verified_brands.json` and governed solely by `shared_hosting_providers.json`.
- **Short & Generic Alias Metadata**: Common English brand terms (`apple`, `chase`, `steam`, `valve`, `visa`, `meta`, `threads`, `x`, `snap`, `zoom`, `booking`, `uber`, `axis`, `cred`) are flagged explicitly in `generic_english_terms` so detectors enforce heightened false-positive guards.
