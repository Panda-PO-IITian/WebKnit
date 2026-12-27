# WebKnit — Natural-English Explanation Engine (`explanation_v1`)

## 1. Unified Single-Explanation Standard

Every WebKnit URL scan produces **one** accurate, natural-English explanation (`explanation.text`, `language = "en"`, `generator_version = "explanation_v1"`). WebKnit intentionally does **not** split output into separate "basic" and "technical" explanation modes.

The explanation engine is **100% deterministic and offline**:
- Zero external LLM calls.
- Zero stochastic phrasing or unbacked inference.
- Identical inputs always yield identical sentences and identical evidence traces.

---

## 2. Deterministic Composition Pipeline

1. **Sentence Drafting (`explanation_templates.py`):** Each policy rule selects specific sentence templates bound directly to observed `NormalizedEvidenceItem` objects (`DraftSentence`), inserting verified brand names, specific impersonation/lookalike mechanics (e.g., lookalike alphabet characters, `@` symbol spoofing, hyphenated brand names, character substitution), directly observed URL wording (e.g., `"login"`), shared-hosting providers, or exact unavailable-component causes.
2. **Deduplication & Conciseness (`explanation_generator.py`):** Sentences are whitespace-normalized, punctuation-checked, deduplicated case-insensitively, and bounded to **2–5 sentences** for valid scans (2 sentences for invalid URLs).
3. **Trace Construction (`ExplanationTraceItem`):** Every emitted sentence records its exact `sentence_index`, `evidence_ids`, `reason_codes`, `supports_role`, and backing `limitations` inside `ResearcherInspectionRecord.explanation_trace`. Public responses expose concise `explanation.evidence_references` without internal debug internals.
4. **Automated Quality Guardrails (`_validate_explanation_quality`):** Before returning, every generated explanation is verified against strict assertions:
   - Rejects forbidden certainty language (`100% safe`, `completely safe`, `guaranteed legitimate`, `100% trusted`, `virus-free`, `fully verified`).
   - Rejects probability mischaracterization and jargon (`probability of phishing`, `% chance`, `Random Forest`, `predict_proba`, `UTS #39`, `eTLD+1`).
   - Rejects false live-check claims while offline (`valid TLS certificate`, `DNS record confirmed`, `newly registered domain`, `appears on a threat-intelligence list`).
   - Rejects any sentence whose `evidence_ids` are empty or fail to resolve in the scan's `EvidenceLedger`.

---

## 3. Faithful Attribution Principle (No Fake Local ML Explanations)

Because Block 3's offline Random Forest produces a class label and uncalibrated benchmark-relative vote score without per-URL SHAP/LIME feature attributions, `explanation_v1` **never** claims that a particular feature *caused* the ML model's prediction and **never** repurposes global feature importance as a per-URL cause.

When directly visible sign-in wording (such as `"login"`) appears in a URL like `https://github.com/login`, WebKnit records a factual `URL_OBSERVED_AUTH_WORDING` item (`source = url_structure`, `direction = neutral`) and explains truthfully that the visible address contains `"login"` (common on both legitimate and scam pages) alongside the separate URL-pattern check concern and the verified GitHub domain match.
