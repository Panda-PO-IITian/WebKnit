# WebKnit — Risk Decision Policy (`risk_policy_v1`)

## 1. Policy Design Philosophy

WebKnit's decision policy (`risk_policy_v1`) determines the final scan verdict using **explicit, deterministic, priority-ordered rules** over normalized evidence—never an arbitrary weighted sum or fabricated risk percentage.

### Five Clear Analytical Layers
1. **Observed Evidence:** Raw structural facts (ML prediction + uncalibrated raw score at `0.40`, Block 5 official domain match / impersonation / lookalike / path mention / shared hosting, visible URL wording).
2. **Model Interpretation:** A phishing ML prediction indicates similarity to phishing URL patterns in benchmark training data (`34.78%` prevalence, `30.35%` unseen-domain external benchmark FPR)—not proof of maliciousness. A legitimate ML prediction does not guarantee safety.
3. **Final Assessment:** One of six canonical verdict codes chosen by `risk_policy_v1`.
4. **Uncertainty:** Explicit recognition of conflicting signals, unavailable components, unlisted domains, page-safety caveats on verified domains, and unrun live checks.
5. **Recommended Action:** A safe, concrete user action consistent with the verdict (never advising users to click suspicious links).

---

## 2. Deterministic Rule Table (`risk_policy_v1`, Priority Order)

| Priority | Rule ID | Condition | Final Verdict | Conflicting Signals |
| ---: | --- | --- | --- | --- |
| 1 | `RULE_INVALID_INPUT` | Malformed, empty, oversized, or unsupported-scheme URL | `invalid_input` | `false` |
| 2 | `RULE_FUTURE_AUTHORITATIVE_THREAT_INTEL` *(Block 8 reserved)* | Registered `threat_intelligence` item with `status=positive`, `strength=strong`, `authoritative=True`, `fresh=True`, and no verified official domain match | `likely_malicious` | Dynamic |
| 3 | `RULE_I_BOTH_SERVICES_UNAVAILABLE` | Both ML classifier and Domain Intelligence are unavailable/errored | `insufficient_information` | `false` |
| 4 | `RULE_G1_MODEL_UNAVAILABLE_STRONG_DOMAIN_WARNING` | ML unavailable/errored AND Domain Intelligence found possible brand impersonation or lookalike | `suspicious` | `false` |
| 5 | `RULE_G2_MODEL_UNAVAILABLE_NO_STRONG_WARNING` | ML unavailable/errored AND no strong domain warning | `insufficient_information` | `false` |
| 6 | `RULE_H1_DOMAIN_UNAVAILABLE_ML_PHISHING` | Domain Intelligence unavailable/errored AND ML flagged phishing | `suspicious` | `false` |
| 7 | `RULE_H2_DOMAIN_UNAVAILABLE_ML_LEGITIMATE` | Domain Intelligence unavailable/errored AND ML predicted legitimate | `insufficient_information` | `false` |
| 8 | `RULE_A_CONFLICTING_ML_AND_OFFICIAL_DOMAIN` | ML flagged phishing (or threat intel hit) AND Domain Intelligence verified an official organisation domain | `mixed_signals` | **`true`** |
| 9 | `RULE_B_CORROBORATED_IMPERSONATION_OR_LOOKALIKE` | ML flagged phishing AND Domain Intelligence found possible brand impersonation or lookalike | `suspicious` | `false` |
| 10 | `RULE_C1_STRONG_IMPERSONATION_DESPITE_LEGIT_ML` | ML predicted legitimate AND Domain Intelligence found strong hostname brand impersonation | `suspicious` | **`true`** |
| 11 | `RULE_C2_LOOKALIKE_OR_MIXED_SCRIPT_WITH_LEGIT_ML` | ML predicted legitimate AND Domain Intelligence found fuzzy lookalike spelling or mixed-script label | `mixed_signals` | **`true`** |
| 12 | `RULE_D_ML_PHISHING_WITHOUT_DOMAIN_CORROBORATION` | ML flagged phishing AND Domain Intelligence found no corroborating brand impersonation (unknown domain, path/query mention, shared hosting, or IP literal) | `suspicious` | `false` |
| 13 | `RULE_E_LEGIT_ML_AND_OFFICIAL_DOMAIN` | ML predicted legitimate AND Domain Intelligence verified an official organisation domain | `no_strong_indicators` | `false` |
| 14 | `RULE_F_LEGIT_ML_AND_NO_STRONG_DOMAIN_WARNING` | ML predicted legitimate AND Domain Intelligence found no strong warning (unknown domain, path/query mention only, or shared hosting alone) | `no_strong_indicators` | `false` |

---

## 3. Non-Escalation & Conservative Verdict Guarantees

- **Conservative `likely_malicious` Policy:** Under `risk_policy_v1`, offline ML scores (even `1.000000`), heuristic hostname impersonation, fuzzy lookalikes, unusual TLDs, IP literals, and shared hosting **never** emit `likely_malicious`. That verdict is reserved for future Block 8 fresh, authoritative external threat-intelligence confirmation.
- **Brand Mentions in Path/Query (Rule J):** `BRAND_MENTION_IN_PATH` and `BRAND_MENTION_IN_QUERY` are normalized with `direction = neutral`, `strength = None`, and never escalate a verdict.
- **Shared Hosting Alone (Rule K):** `SHARED_HOSTING_USER_TENANT` is normalized as `direction = neutral`, `strength = None` contextual evidence and never independently creates a `suspicious` verdict.
- **Unknown Domains:** `NO_VERIFIED_OFFICIAL_DOMAIN_MATCH` is `neutral` (`status = inconclusive`) so unlisted legitimate websites are never penalized for curated registry scope.
- **Corrupted/Inconsistent ML Data:** If `raw_score` is missing or `(raw_score >= operating_threshold)` contradicts `predicted_class`, normalization rejects the ML output as `status = error` (`ML_SCORE_MISSING` / `ML_PREDICTION_INCONSISTENT`) and routes through Rules G1/G2 rather than trusting corrupted predictions.
