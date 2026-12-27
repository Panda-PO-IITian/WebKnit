# WebKnit — Frontend Architecture (Block 9)

This document describes the architecture, directory structure, state management, routing, and backend-authority boundaries of the public-facing **WebKnit** User View (`frontend/`).

---

## 1. Technology Stack & Dependency Discipline

WebKnit's public frontend is intentionally lightweight, strict-typed, and free of bloated UI frameworks or premature charting dependencies (charts belong exclusively to Block 10's Researcher Dashboard):

- **Runtime & UI**: React `19.2` + TypeScript `5.8` (strict mode enabled)
- **Bundler & Dev Server**: Vite `6.4` (`es2022` target, manual vendor/icon chunking + `React.lazy` below-the-fold sections)
- **Routing**: React Router `7.1` (`createBrowserRouter`, fallback redirect to `/`)
- **Icons**: `lucide-react` (tree-shaken vector icons)
- **Styling**: Custom CSS custom properties (`tokens.css`) + scoped CSS Modules (`*.module.css`) — zero external CSS frameworks, zero runtime CSS-in-JS overhead
- **Testing**: Vitest `3.2` + React Testing Library + `@testing-library/user-event` + `@testing-library/jest-dom` + `jsdom`, plus local Chrome real-browser E2E via `playwright-core`

---

## 2. Directory Structure

```text
frontend/
├── index.html                           # Fonts, page title, favicon, semantic mount root
├── package.json                         # Minimal scripts: dev, build, preview, test, typecheck
├── tsconfig.json                        # Strict TypeScript config (noUnusedLocals/Parameters)
├── vite.config.ts                       # Vite + Vitest unified config & manual chunking
├── .env.example                         # VITE_API_BASE_URL, VITE_REQUEST_TIMEOUT_MS
├── public/
│   ├── logo.svg                         # Original WebKnit interlocking knot-node brand mark
│   ├── favicon.svg                      # 32x32 WebKnit browser icon
│   └── illustrations/
│       └── network-mesh.svg             # Subtle low-contrast geometric hero backdrop
├── scripts/
│   └── verify_ui_e2e.mjs                # Real-Chrome live-backend E2E, responsive & visual review runner
└── src/
    ├── main.tsx                         # Global CSS load order + StrictMode mount
    ├── vite-env.d.ts                    # Typed Vite env vars
    ├── app/
    │   ├── App.tsx                      # Root providers + RouterProvider
    │   ├── providers.tsx                # Accessible live toast region context
    │   └── router.tsx                   # Public User View route table (/)
    ├── config/
    │   └── environment.ts               # Safe env parsing with http://127.0.0.1:8000 default
    ├── styles/
    │   ├── tokens.css                   # Colors, typography, 8px spacing, radii, shadows, motion
    │   ├── reset.css                    # Minimal accessible CSS reset & reduced-motion media rule
    │   ├── global.css                   # Base typography, container (.wk-container), skip link, focus rings
    │   └── utilities.css                # .sr-only, entrance animation utility
    ├── services/
    │   ├── apiClient.ts                 # Typed fetch wrapper (AbortSignal, timeout, credentials: "omit")
    │   └── apiErrors.ts                 # Structured ErrorEnvelope parser & HTTP status classification
    ├── layouts/
    │   └── PublicLayout.tsx             # Skip link, sticky Navbar, <main id="main-content">, Footer
    ├── components/
    │   ├── layout.module.css            # Navbar, mobile drawer, Footer styling
    │   ├── BrandLogo.tsx                # Original inline SVG knot-node mark + WebKnit wordmark
    │   ├── Navbar.tsx                   # Sticky header, desktop nav, keyboard-dismissible mobile drawer
    │   ├── Footer.tsx                   # WebKnit footer, section anchors, honest limitations note
    │   └── ui/
    │       ├── ui.module.css            # Primitive styles
    │       ├── Accordion.tsx            # Accessible disclosure (aria-expanded, aria-controls)
    │       ├── Badge.tsx                # Semantic status badges (6 tones)
    │       ├── Button.tsx               # Primary, secondary, ghost, danger-outline buttons
    │       ├── Card.tsx                 # Standard, elevated, interactive surface cards
    │       ├── EmptyState.tsx           # Clean empty-state panel
    │       ├── Skeleton.tsx             # Indeterminate placeholder bars
    │       └── Toast.tsx                # Polite status toast region
    ├── features/
    │   ├── scanner/
    │   │   ├── api/scanApi.ts           # Typed endpoint functions (/capabilities, /scan, /scan/batch)
    │   │   ├── schemas/scanTypes.ts     # Exact TypeScript mirrors of FastAPI OpenAPI v0.8.0 schemas
    │   │   ├── utils/
    │   │   │   ├── scanFormatter.ts     # Verdict metadata, status labels, URL pre-validation, copy text
    │   │   │   └── urlRedaction.ts      # Sensitive query/userinfo detection & localStorage redaction
    │   │   ├── hooks/
    │   │   │   ├── useCapabilities.ts   # Fetches GET /api/v1/capabilities on mount
    │   │   │   ├── useRecentScans.ts    # Browser-local history (max 20, automatic redaction)
    │   │   │   └── useScan.ts           # Single/batch scan execution, duplicate guard, AbortController
    │   │   ├── components/
    │   │   │   ├── scanner.module.css   # Hero, tabs, single/batch inputs, advanced options, loading
    │   │   │   ├── result.module.css    # Verdict header, explanation, evidence, domain, live checks, history
    │   │   │   ├── ScannerHero.tsx      # Hero copy, mode switcher, card shell, privacy footer strip
    │   │   │   ├── ScannerForm.tsx      # Single URL input, Paste/Clear, client validation, Scan button
    │   │   │   ├── BatchScannerForm.tsx # Multi-line batch textarea, dynamic 20/5 limit enforcement
    │   │   │   ├── AdvancedScanOptions.tsx # Collapsible 6 live-check opt-ins & server availability badges
    │   │   │   ├── PrivacyConsent.tsx   # Separate unchecked third-party consent & sensitive-param warning
    │   │   │   ├── ScanLoading.tsx      # Honest indeterminate loader (zero fake percentages) + Cancel
    │   │   │   ├── ScanResult.tsx       # Composed full result hierarchy
    │   │   │   ├── VerdictHeader.tsx    # Verdict banner, badges, host, timestamp, Copy/Rescan actions
    │   │   │   ├── ExplanationCard.tsx  # Verbatim backend explanation (sole explanation mode)
    │   │   │   ├── RecommendationCard.tsx # Backend recommended action (never links suspicious URLs)
    │   │   │   ├── EvidenceSection.tsx  # Supporting, reassuring & contextual evidence groups
    │   │   │   ├── DomainInformation.tsx # Parsed host, verified brand, lookalike/IDN & shared hosting
    │   │   │   ├── SecurityChecks.tsx   # Per-check status slots + URLhaus/Web Risk provider breakdown
    │   │   │   ├── ScanTechnicalDetails.tsx # Collapsible provenance, reason codes, timings, raw score note
    │   │   │   ├── BatchScanResults.tsx # Order-preserving batch result list with per-item detail inspection
    │   │   │   └── RecentScans.tsx      # Collapsible browser-local history with Open/Rescan/Clear controls
    │   │   ├── pages/ScannerPage.tsx    # Top-level User View orchestration & lazy below-the-fold sections
    │   │   └── __tests__/               # 5 Vitest + React Testing Library suites (26 tests)
    │   ├── how-it-works/
    │   │   ├── sections.module.css      # Shared layout styles for How It Works, Privacy, About
    │   │   └── HowItWorks.tsx           # Lazy-loaded 3-step flow & 6 authentic capability cards
    │   └── privacy/
    │       └── PrivacyInformation.tsx   # Lazy-loaded Trust & Privacy pillars + About WebKnit card
    └── test/
        ├── setupTests.ts                # Vitest jsdom mocks & cleanup hooks
        └── fixtures.ts                  # Typed backend-aligned fixtures for unit/component testing
```

---

## 3. Architectural Invariants

1. **Backend Remains Sole Decision Authority**: The frontend never runs ML inference, never computes verdict thresholds, never overrides `final_assessment.verdict`, and never rewrites `explanation.text`.
2. **Exact Input Preservation**: Client-side validation rejects empty strings, whitespace/control characters, overlong strings, and disallowed schemes (`javascript:`, `data:`, `file:`, `mailto:`, etc.), but never silently prepends `https://` or alters the user's trimmed string before sending it to FastAPI.
3. **Strict Request Hygiene**: `apiClient.ts` sends `credentials: "omit"` and strictly typed request payloads (`url`/`urls`, `live_checks`, `third_party_url_sharing_consent`) matching Pydantic's `extra="forbid"` backend models.
4. **Honest Progress & States**: `ScanLoading` never fabricates percentages or claims sub-checks finished before the real HTTP response resolves. Unavailable, not-requested, error, and negative states render distinct visual labels and semantic tones.
5. **Performance Discipline**: Below-the-fold educational sections (`HowItWorks`, `PrivacyInformation`) are code-split via `React.lazy`, while React core (`vendor`) and icons (`icons`) are split into cacheable Vite chunks.
