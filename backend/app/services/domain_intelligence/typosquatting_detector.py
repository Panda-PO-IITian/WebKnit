"""Bounded hostname brand-impersonation and typosquatting detector.

Design guarantees:
    * Short-circuits immediately with zero fuzzy comparisons when the destination
      hostname already matches a verified official domain.
    * Operates strictly on hostname labels (and deceptive ``@`` userinfo), never
      on URL paths or query parameters.
    * Applies strict length-tiered edit-distance bounds and generic-English-word
      safeguards so unrelated domains (``pineapple.example``, ``purchase.example``,
      ``viva.example``, ``apple-orchard.example``) do not trigger false alarms.
    * Returns distinct ``possible_brand_impersonation`` and
      ``possible_brand_lookalike`` evidence records — never a final phishing verdict.
"""

from __future__ import annotations

import re

from backend.app.services.domain_intelligence.brand_registry import (
    BrandTokenEntry,
    LoadedBrandRegistry,
)
from backend.app.services.domain_intelligence.domain_parser import ParsedUrlContext
from backend.app.services.domain_intelligence.hostname_normalizer import NormalizedHostname
from backend.app.services.domain_intelligence.schemas import (
    AnalysisStatus,
    BrandImpersonationCandidate,
    EvidenceCategory,
    HostingAnalysisResult,
    HostingClassification,
    IdnAnalysisResult,
    OfficialDomainResult,
)

# Security, credential, financial, and account-lure tokens commonly paired with impersonated brands
_SECURITY_KEYWORDS: frozenset[str] = frozenset(
    {
        "account",
        "accounts",
        "alert",
        "app",
        "auth",
        "authenticate",
        "bank",
        "banking",
        "billing",
        "card",
        "care",
        "claim",
        "client",
        "confirm",
        "confirmation",
        "connect",
        "credential",
        "customer",
        "delivery",
        "help",
        "helpdesk",
        "id",
        "identity",
        "invoice",
        "kyc",
        "limit",
        "lock",
        "login",
        "logon",
        "mail",
        "member",
        "myaccount",
        "netbanking",
        "official",
        "online",
        "order",
        "otp",
        "package",
        "parcel",
        "pass",
        "password",
        "pay",
        "payment",
        "payments",
        "portal",
        "recover",
        "recovery",
        "refund",
        "reset",
        "restore",
        "reward",
        "rewards",
        "safe",
        "sec",
        "secure",
        "security",
        "service",
        "services",
        "signin",
        "signon",
        "sso",
        "support",
        "suspend",
        "suspended",
        "track",
        "tracking",
        "unlock",
        "update",
        "upi",
        "user",
        "validate",
        "validation",
        "verification",
        "verify",
        "wallet",
        "web",
        "webmail",
    }
)

# Common ASCII homomorphic/leet character substitutions used in typosquatting
_LEET_CHAR_VARIANTS: dict[str, tuple[str, ...]] = {
    "0": ("o",),
    "1": ("l", "i"),
    "3": ("e",),
    "4": ("a",),
    "5": ("s",),
    "7": ("t",),
    "8": ("b",),
}
_LEET_DIGRAPH_SUBS: tuple[tuple[str, str], ...] = (
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
)
_USERINFO_TOKEN_RE = re.compile(r"[^a-z0-9]+")


def _bounded_osa_distance(a: str, b: str, max_dist: int) -> int:
    """Compute Optimal String Alignment (Damerau-Levenshtein) distance bounded by ``max_dist``.

    Returns ``max_dist + 1`` early when the true edit distance exceeds ``max_dist``.
    """
    len_a, len_b = len(a), len(b)
    if abs(len_a - len_b) > max_dist:
        return max_dist + 1
    if a == b:
        return 0

    prev_prev = list(range(len_b + 1))
    prev = list(range(len_b + 1))

    for i in range(1, len_a + 1):
        curr = [i] + [max_dist + 1] * len_b
        row_min = i
        j_start = max(1, i - max_dist)
        j_end = min(len_b, i + max_dist)

        for j in range(j_start, j_end + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            val = min(
                prev[j] + 1,  # deletion
                curr[j - 1] + 1,  # insertion
                prev[j - 1] + cost,  # substitution
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                val = min(val, prev_prev[j - 2] + 1)  # adjacent transposition
            curr[j] = val
            if val < row_min:
                row_min = val

        if row_min > max_dist:
            return max_dist + 1
        prev_prev, prev = prev, curr

    return prev[len_b]


def _generate_leet_normalizations(label: str) -> set[str]:
    """Generate bounded ASCII leet/homomorphic normalizations if substitution patterns exist."""
    candidates: set[str] = set()
    working = {label}

    # Apply digraph replacements (rn->m, vv->w, cl->d)
    for src, dst in _LEET_DIGRAPH_SUBS:
        if src in label:
            next_set = set(working)
            for item in working:
                if src in item:
                    next_set.add(item.replace(src, dst))
            working = next_set

    # Apply digit-to-letter substitutions (capped to <= 3 ambiguous '1' digits to stay bounded)
    for base in list(working):
        if not any(ch in _LEET_CHAR_VARIANTS for ch in base):
            continue
        if base.count("1") > 3:
            # Deterministic single-pass fallback when many 1s appear
            for rep_one in ("l", "i"):
                mapped = "".join(
                    rep_one if ch == "1" else _LEET_CHAR_VARIANTS.get(ch, (ch,))[0] for ch in base
                )
                candidates.add(mapped)
            continue

        partials = [""]
        for ch in base:
            options = _LEET_CHAR_VARIANTS.get(ch, (ch,))
            partials = [prefix + opt for prefix in partials for opt in options]
        candidates.update(partials)

    candidates.update(working)
    candidates.discard(label)
    return candidates


def _is_repeated_char_typo(candidate: str, target: str) -> bool:
    """Return True when ``candidate`` is ``target`` with one duplicated character."""
    if len(candidate) != len(target) + 1:
        return False
    for idx in range(len(candidate)):
        if (
            idx > 0
            and candidate[idx] == candidate[idx - 1]
            and candidate[:idx] + candidate[idx + 1 :] == target
        ):
            return True
    return False


def _is_adjacent_transposition(candidate: str, target: str) -> bool:
    """Return True when ``candidate`` differs from ``target`` by one adjacent character swap."""
    if len(candidate) != len(target):
        return False
    diffs = [i for i in range(len(candidate)) if candidate[i] != target[i]]
    return (
        len(diffs) == 2
        and diffs[1] == diffs[0] + 1
        and candidate[diffs[0]] == target[diffs[1]]
        and candidate[diffs[1]] == target[diffs[0]]
    )


def _classify_edit_reason(candidate: str, target: str, dist: int) -> str:
    if dist == 1:
        if len(candidate) == len(target) - 1:
            return "LOOKALIKE_MISSING_CHAR"
        if _is_repeated_char_typo(candidate, target):
            return "LOOKALIKE_REPEATED_CHAR"
        if _is_adjacent_transposition(candidate, target):
            return "LOOKALIKE_TRANSPOSITION"
        if len(candidate) == len(target):
            return "LOOKALIKE_CHAR_SUBSTITUTION"
    return "LOOKALIKE_EDIT_DISTANCE"


def _extract_candidate_labels(
    parsed: ParsedUrlContext,
    normalized_host: NormalizedHostname,
    hosting_result: HostingAnalysisResult,
) -> tuple[str, tuple[str, ...]]:
    """Return (primary_label, subdomain_labels) scoped safely away from shared-hosting suffixes."""
    if hosting_result.hosting_classification == HostingClassification.USER_CONTROLLED_TENANT:
        primary = (hosting_result.tenant_identifier or "").lower()
        subs = tuple(
            lbl.lower()
            for lbl in (hosting_result.sub_tenant_prefix or "").split(".")
            if lbl
        )
        return (primary, subs)

    if hosting_result.hosting_classification == HostingClassification.OFFICIAL_PROVIDER_ROOT:
        return ("", ())

    labels = normalized_host.labels_ascii
    if not labels:
        return ("", ())

    # Handle RBI .bank.in and standard PSL registrable domains cleanly
    reg = parsed.normalized.registrable_domain.lower()
    if reg == "bank.in" and len(labels) >= 3:
        primary = labels[-3]
        subs = labels[:-3]
        return (primary, subs)

    if reg and "." in reg:
        reg_labels = reg.split(".")
        primary = reg_labels[0]
        sub_count = max(0, len(labels) - len(reg_labels))
        subs = labels[:sub_count]
        return (primary, subs)

    if len(labels) >= 2:
        return (labels[-2], labels[:-2])
    return (labels[0], ())


def _evaluate_token_edit_match(
    candidate: str,
    entry: BrandTokenEntry,
) -> tuple[str, int, float] | None:
    """Return (reason_code, edit_distance, normalized_similarity) or None if not a bounded lookalike."""
    token = entry.token
    if candidate == token:
        return None

    # 1. Explicit ASCII leet/homomorphic substitution check (allowed down to length 4 when digits/digraphs match)
    if len(token) >= 4:
        leet_forms = _generate_leet_normalizations(candidate)
        if token in leet_forms:
            dist = _bounded_osa_distance(candidate, token, max_dist=3)
            denom = max(len(candidate), len(token), 1)
            sim = round(max(0.0, 1.0 - (dist / denom)), 4)
            return ("LOOKALIKE_CHAR_SUBSTITUTION", dist, sim)

    # 2. Strict short-token protection: never apply fuzzy edit distance to tokens <= 4 chars
    if len(token) <= 4:
        return None

    # 3. Length-tiered bounded OSA edit distance
    if len(token) <= 8:
        max_dist = 1
        min_sim = 0.80
    else:
        max_dist = 2
        min_sim = 0.78

    dist = _bounded_osa_distance(candidate, token, max_dist=max_dist)
    if dist == 0 or dist > max_dist:
        return None

    denom = max(len(candidate), len(token), 1)
    sim = round(1.0 - (dist / denom), 4)
    if sim < min_sim:
        return None

    reason = _classify_edit_reason(candidate, token, dist)

    # Extra false-positive guard for generic 5-letter English brand names (apple, chase, steam, valve):
    # single-letter unrelated English words (e.g., apply, ample, phase, stream) are NOT flagged;
    # only missing char (aple), repeated char (appple), or adjacent transposition (appel) triggers.
    if entry.is_generic_english and len(token) == 5 and reason in {
        "LOOKALIKE_CHAR_SUBSTITUTION",
        "LOOKALIKE_EDIT_DISTANCE",
    }:
        return None

    return (reason, dist, sim)


def detect_brand_impersonation_and_lookalikes(
    parsed: ParsedUrlContext,
    normalized_host: NormalizedHostname,
    brand_registry: LoadedBrandRegistry,
    official_domain_result: OfficialDomainResult,
    idn_result: IdnAnalysisResult,
    hosting_result: HostingAnalysisResult,
) -> tuple[list[BrandImpersonationCandidate], list[BrandImpersonationCandidate]]:
    """Detect possible hostname brand impersonation and bounded lookalikes offline.

    Returns
    -------
    tuple[list[BrandImpersonationCandidate], list[BrandImpersonationCandidate]]
        ``(possible_impersonations, possible_lookalikes)``.
    """
    if (
        not normalized_host.is_valid
        or normalized_host.is_ip
        or official_domain_result.status == AnalysisStatus.VERIFIED
    ):
        return ([], [])

    impersonations: list[BrandImpersonationCandidate] = []
    lookalikes: list[BrandImpersonationCandidate] = []
    seen_impersonation_brands: set[str] = set()
    seen_lookalike_brands: set[str] = set()

    ascii_host = normalized_host.ascii_hostname

    # ------------------------------------------------------------------
    # 1. Deceptive '@' userinfo containing a verified official domain or distinctive brand
    # ------------------------------------------------------------------
    if parsed.has_userinfo and parsed.userinfo:
        userinfo_lower = parsed.userinfo.lower()
        userinfo_tokens = {tok for tok in _USERINFO_TOKEN_RE.split(userinfo_lower) if tok}
        for official_dom, brand_id, display_name in brand_registry.official_domain_strings:
            if brand_id in seen_impersonation_brands:
                continue
            if official_dom in userinfo_lower:
                seen_impersonation_brands.add(brand_id)
                impersonations.append(
                    BrandImpersonationCandidate(
                        brand_id=brand_id,
                        display_name=display_name,
                        evidence_category=EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION,
                        matched_hostname_label=parsed.userinfo,
                        target_brand_token=official_dom,
                        official_reference_domain=official_dom,
                        reason_code="DECEPTIVE_USERINFO_BRAND_SPOOF",
                        detail=(
                            f"Deceptive URL userinfo ('{parsed.userinfo}@') contains verified "
                            f"official domain '{official_dom}' ({display_name}), while the actual "
                            f"destination hostname is '{ascii_host}'."
                        ),
                    )
                )
        for entry in brand_registry.brand_tokens:
            if entry.brand_id in seen_impersonation_brands:
                continue
            if len(entry.token) >= 4 and not entry.is_generic_english and entry.token in userinfo_tokens:
                seen_impersonation_brands.add(entry.brand_id)
                impersonations.append(
                    BrandImpersonationCandidate(
                        brand_id=entry.brand_id,
                        display_name=entry.display_name,
                        evidence_category=EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION,
                        matched_hostname_label=parsed.userinfo,
                        target_brand_token=entry.token,
                        official_reference_domain=entry.official_reference_domain,
                        reason_code="DECEPTIVE_USERINFO_BRAND_SPOOF",
                        detail=(
                            f"Deceptive URL userinfo ('{parsed.userinfo}@') references brand "
                            f"'{entry.display_name}' while routing to '{ascii_host}'."
                        ),
                    )
                )

    # ------------------------------------------------------------------
    # 2. Verified official domain embedded inside an unverified hostname
    #    (e.g., paypal.com.attacker.example, www-paypal-com.attacker.example)
    # ------------------------------------------------------------------
    host_hyphen_normalized = ascii_host.replace("-", ".")
    for official_dom, brand_id, display_name in brand_registry.official_domain_strings:
        if brand_id in seen_impersonation_brands:
            continue
        if len(official_dom) < 6:
            # Skip ultra-short domains like x.com unless exact dot-boundary prefix/middle
            dot_pattern = f"{official_dom}."
            if ascii_host.startswith(dot_pattern) or f".{dot_pattern}" in ascii_host:
                seen_impersonation_brands.add(brand_id)
                impersonations.append(
                    BrandImpersonationCandidate(
                        brand_id=brand_id,
                        display_name=display_name,
                        evidence_category=EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION,
                        matched_hostname_label=ascii_host,
                        target_brand_token=official_dom,
                        official_reference_domain=official_dom,
                        reason_code="OFFICIAL_DOMAIN_EMBEDDED_IN_HOSTNAME",
                        detail=(
                            f"Unverified hostname '{ascii_host}' embeds official domain "
                            f"'{official_dom}' ({display_name}) before a different destination domain."
                        ),
                    )
                )
            continue

        if (
            ascii_host.startswith(f"{official_dom}.")
            or f".{official_dom}." in ascii_host
            or host_hyphen_normalized.startswith(f"{official_dom}.")
            or f".{official_dom}." in host_hyphen_normalized
        ):
            seen_impersonation_brands.add(brand_id)
            impersonations.append(
                BrandImpersonationCandidate(
                    brand_id=brand_id,
                    display_name=display_name,
                    evidence_category=EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION,
                    matched_hostname_label=ascii_host,
                    target_brand_token=official_dom,
                    official_reference_domain=official_dom,
                    reason_code="OFFICIAL_DOMAIN_EMBEDDED_IN_HOSTNAME",
                    detail=(
                        f"Unverified hostname '{ascii_host}' embeds official domain string "
                        f"'{official_dom}' ({display_name}) ahead of an unrelated registrable domain."
                    ),
                )
            )

    # ------------------------------------------------------------------
    # 3. Promote UTS #39 IDN homoglyph confusables from idn_analyzer
    # ------------------------------------------------------------------
    for conf in idn_result.possible_confusables:
        if conf.brand_id in seen_impersonation_brands:
            continue
        seen_impersonation_brands.add(conf.brand_id)
        impersonations.append(
            BrandImpersonationCandidate(
                brand_id=conf.brand_id,
                display_name=conf.display_name,
                evidence_category=EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION,
                matched_hostname_label=conf.hostname_label_unicode,
                target_brand_token=conf.target_label,
                official_reference_domain=conf.official_domain,
                reason_code="IDN_HOMOGLYPH_CONFUSABLE",
                detail=conf.detail,
            )
        )

    # ------------------------------------------------------------------
    # 4. Structural impersonation on primary label & subdomains
    # ------------------------------------------------------------------
    primary_label, subdomain_labels = _extract_candidate_labels(
        parsed, normalized_host, hosting_result
    )
    all_labels_with_role: list[tuple[str, bool]] = []
    if primary_label:
        all_labels_with_role.append((primary_label, False))
    for sub in subdomain_labels:
        if sub and sub != "www":
            all_labels_with_role.append((sub, True))

    for label, is_subdomain in all_labels_with_role:
        if label.startswith("xn--"):
            # IDN labels are handled via UTS #39 confusable analysis above
            continue
        segments = [seg for seg in label.split("-") if seg]
        collapsed = "".join(segments)
        has_security_kw = any(seg in _SECURITY_KEYWORDS for seg in segments)
        # Also check if any sibling subdomain carries a security keyword (e.g., login.paypal.attacker.example)
        sibling_has_security_kw = any(
            sub_seg in _SECURITY_KEYWORDS
            for other_lbl, _ in all_labels_with_role
            if other_lbl != label
            for sub_seg in other_lbl.split("-")
        )

        # 4a. Hyphen-split brand imitation (e.g., pay-pal.example -> paypal, micro-soft.example -> microsoft)
        if len(segments) >= 2:
            for entry in brand_registry.brand_tokens:
                if entry.brand_id in seen_impersonation_brands:
                    continue
                if (
                    len(entry.token) >= 5
                    and collapsed == entry.token
                    and (not entry.is_generic_english or has_security_kw or sibling_has_security_kw)
                ):
                    seen_impersonation_brands.add(entry.brand_id)
                    impersonations.append(
                        BrandImpersonationCandidate(
                            brand_id=entry.brand_id,
                            display_name=entry.display_name,
                            evidence_category=EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION,
                            matched_hostname_label=label,
                            target_brand_token=entry.token,
                            official_reference_domain=entry.official_reference_domain,
                            reason_code="HYPHENATED_BRAND_IMITATION",
                            detail=(
                                f"Hostname label '{label}' splits verified brand name "
                                f"'{entry.token}' ({entry.display_name}) with hyphens."
                            ),
                        )
                    )

        # 4b. Brand + security keywords OR deceptive subdomain / hyphenated brand stuffing
        for entry in brand_registry.brand_tokens:
            if entry.brand_id in seen_impersonation_brands:
                continue
            tok = entry.token

            # Ultra-short 1-2 char aliases ('x', 'vi') never trigger standalone label impersonation
            if len(tok) <= 2:
                continue

            exact_segment_hit = tok in segments

            if exact_segment_hit and (has_security_kw or sibling_has_security_kw):
                seen_impersonation_brands.add(entry.brand_id)
                impersonations.append(
                    BrandImpersonationCandidate(
                        brand_id=entry.brand_id,
                        display_name=entry.display_name,
                        evidence_category=EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION,
                        matched_hostname_label=label,
                        target_brand_token=tok,
                        official_reference_domain=entry.official_reference_domain,
                        reason_code="BRAND_WITH_SECURITY_KEYWORDS",
                        detail=(
                            f"Unverified hostname label '{label}' combines brand token '{tok}' "
                            f"({entry.display_name}) with security or account-related keywords."
                        ),
                    )
                )
                continue

            # Distinctive non-generic brand (len >= 5) used in a deceptive subdomain or multi-word label
            if not entry.is_generic_english and len(tok) >= 5:
                if exact_segment_hit and is_subdomain:
                    seen_impersonation_brands.add(entry.brand_id)
                    impersonations.append(
                        BrandImpersonationCandidate(
                            brand_id=entry.brand_id,
                            display_name=entry.display_name,
                            evidence_category=EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION,
                            matched_hostname_label=label,
                            target_brand_token=tok,
                            official_reference_domain=entry.official_reference_domain,
                            reason_code="BRAND_IN_DECEPTIVE_SUBDOMAIN",
                            detail=(
                                f"Subdomain label '{label}' uses verified brand name '{tok}' "
                                f"({entry.display_name}) beneath an unverified parent domain."
                            ),
                        )
                    )
                    continue

                if exact_segment_hit and len(segments) >= 2:
                    seen_impersonation_brands.add(entry.brand_id)
                    impersonations.append(
                        BrandImpersonationCandidate(
                            brand_id=entry.brand_id,
                            display_name=entry.display_name,
                            evidence_category=EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION,
                            matched_hostname_label=label,
                            target_brand_token=tok,
                            official_reference_domain=entry.official_reference_domain,
                            reason_code="BRAND_EMBEDDED_IN_HOSTNAME",
                            detail=(
                                f"Unverified hostname label '{label}' embeds brand token '{tok}' "
                                f"({entry.display_name}) alongside extra words."
                            ),
                        )
                    )
                    continue

                # Concatenated distinctive brand + security keyword (e.g., paypallogin.example, securepaypal.example)
                if len(tok) >= 6 and len(segments) == 1 and tok in label and label != tok:
                    remainder = label.replace(tok, "", 1)
                    if remainder in _SECURITY_KEYWORDS:
                        seen_impersonation_brands.add(entry.brand_id)
                        impersonations.append(
                            BrandImpersonationCandidate(
                                brand_id=entry.brand_id,
                                display_name=entry.display_name,
                                evidence_category=EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION,
                                matched_hostname_label=label,
                                target_brand_token=tok,
                                official_reference_domain=entry.official_reference_domain,
                                reason_code="BRAND_EMBEDDED_IN_REGISTRABLE_DOMAIN",
                                detail=(
                                    f"Unverified domain label '{label}' concatenates verified brand "
                                    f"'{tok}' ({entry.display_name}) with lure token '{remainder}'."
                                ),
                            )
                        )

    # ------------------------------------------------------------------
    # 5. Bounded Lookalike / Typosquatting Comparisons
    #    (primary label, non-generic hyphen segments >= 5, and subdomain labels >= 5)
    # ------------------------------------------------------------------
    fuzzy_targets: list[str] = []
    if primary_label and not primary_label.startswith("xn--"):
        fuzzy_targets.append(primary_label)
        for seg in primary_label.split("-"):
            if len(seg) >= 4 and seg != primary_label and seg not in _SECURITY_KEYWORDS:
                fuzzy_targets.append(seg)
    for sub in subdomain_labels:
        if sub and sub != "www" and not sub.startswith("xn--") and len(sub) >= 4:
            fuzzy_targets.append(sub)
            for seg in sub.split("-"):
                if len(seg) >= 4 and seg != sub and seg not in _SECURITY_KEYWORDS:
                    fuzzy_targets.append(seg)

    # Deduplicate while preserving order
    unique_fuzzy_targets = list(dict.fromkeys(fuzzy_targets))

    for cand in unique_fuzzy_targets:
        best_match: tuple[float, int, str, BrandTokenEntry] | None = None
        for entry in brand_registry.brand_tokens:
            if entry.brand_id in seen_impersonation_brands or entry.brand_id in seen_lookalike_brands:
                continue
            eval_res = _evaluate_token_edit_match(cand, entry)
            if eval_res is None:
                continue
            reason_code, dist, sim = eval_res
            # Prefer highest similarity, then lowest edit distance, then official domain label
            score_tuple = (sim, -dist, 1 if entry.from_official_label else 0)
            if best_match is None or score_tuple > (
                best_match[0],
                -best_match[1],
                1 if best_match[3].from_official_label else 0,
            ):
                best_match = (sim, dist, reason_code, entry)

        if best_match is not None:
            sim, dist, reason_code, entry = best_match
            seen_lookalike_brands.add(entry.brand_id)
            lookalikes.append(
                BrandImpersonationCandidate(
                    brand_id=entry.brand_id,
                    display_name=entry.display_name,
                    evidence_category=EvidenceCategory.POSSIBLE_BRAND_LOOKALIKE,
                    matched_hostname_label=cand,
                    target_brand_token=entry.token,
                    official_reference_domain=entry.official_reference_domain,
                    reason_code=reason_code,
                    edit_distance=dist,
                    normalized_similarity=sim,
                    detail=(
                        f"Hostname label '{cand}' closely resembles verified brand token "
                        f"'{entry.token}' ({entry.display_name}, official domain "
                        f"'{entry.official_reference_domain}'; edit_distance={dist}, "
                        f"similarity={sim:.2f}). Reported strictly as a possible lookalike, "
                        "not confirmed phishing."
                    ),
                )
            )

    return (impersonations, lookalikes)
