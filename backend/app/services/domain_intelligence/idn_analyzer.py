"""Offline IDN, Punycode, mixed-script, and UTS #39 confusable analyzer.

Standards implemented:
    * Unicode Technical Standard #39 (UTS #39 — Unicode Security Mechanisms,
      https://www.unicode.org/reports/tr39/) ``skeleton(X)`` algorithm using the
      bundled official Unicode 16.0.0 ``confusables.txt`` mapping table.
    * Unicode Standard Annex #24 (UAX #24 — Unicode Script Property) using the
      bundled official Unicode 16.0.0 ``Scripts.txt`` property table.

Key safety rules:
    * UTS #39 skeletons are used STRICTLY for internal similarity comparison;
      they are never returned as or substituted for ``unicode_hostname``.
    * Legitimate single-script internationalised domains (e.g., German Latin
      ``münchen.de``, Russian Cyrillic ``пример.рф``, Hindi Devanagari
      ``उदाहरण.भारत``, Japanese ``例え.jp``) are NOT flagged as suspicious merely
      for containing non-ASCII characters.
    * Recomputes cached skeletons automatically whenever the Unicode data file
      or brand registry changes.
"""

from __future__ import annotations

import bisect
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from backend.app.services.domain_intelligence.brand_registry import (
    DEFAULT_REGISTRY_DIR,
    LoadedBrandRegistry,
)
from backend.app.services.domain_intelligence.hostname_normalizer import NormalizedHostname
from backend.app.services.domain_intelligence.schemas import (
    AnalysisStatus,
    ConfusableMatchEvidence,
    IdnAnalysisResult,
    OfficialDomainResult,
)

DEFAULT_CONFUSABLES_PATH = DEFAULT_REGISTRY_DIR / "uts39_confusables_16.0.0.txt"
DEFAULT_SCRIPTS_PATH = DEFAULT_REGISTRY_DIR / "unicode_scripts_16.0.0.txt"
UNICODE_DATA_VERSION = unicodedata.unidata_version

# Scripts ignored for mixed-script conflict detection per UTS #39 Section 5
_NEUTRAL_SCRIPTS = frozenset({"Common", "Inherited", "Unknown"})

# Coherent multi-script writing systems per UTS #39 Section 5.1 (not deceptive mixed-script)
_JAPANESE_SCRIPTS = frozenset({"Han", "Hiragana", "Katakana"})
_KOREAN_SCRIPTS = frozenset({"Han", "Hangul"})


@dataclass(frozen=True)
class UnicodeSecurityTables:
    """Loaded immutable Unicode 16.0.0 UTS #39 confusable & UAX #24 script tables."""

    unicode_version: str
    confusable_map: dict[int, str]
    script_starts: tuple[int, ...]
    script_ends: tuple[int, ...]
    script_names: tuple[str, ...]


@lru_cache(maxsize=2)
def load_unicode_security_tables(
    confusables_path: str = str(DEFAULT_CONFUSABLES_PATH.resolve()),
    scripts_path: str = str(DEFAULT_SCRIPTS_PATH.resolve()),
) -> UnicodeSecurityTables:
    """Parse bundled Unicode 16.0.0 confusables.txt and Scripts.txt once into memory."""
    conf_map: dict[int, str] = {}
    parsed_version = UNICODE_DATA_VERSION

    conf_file = Path(confusables_path)
    if conf_file.exists():
        for raw_line in conf_file.read_text(encoding="utf-8-sig").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("# Version:"):
                parsed_version = line.split(":", 1)[1].strip()
                continue
            if line.startswith("#"):
                continue
            body = line.split("#", 1)[0]
            parts = [p.strip() for p in body.split(";")]
            if len(parts) < 2 or not parts[0] or not parts[1]:
                continue
            src_cp = int(parts[0], 16)
            tgt_chars = "".join(chr(int(hex_tok, 16)) for hex_tok in parts[1].split())
            conf_map[src_cp] = tgt_chars

    intervals: list[tuple[int, int, str]] = []
    scripts_file = Path(scripts_path)
    if scripts_file.exists():
        for raw_line in scripts_file.read_text(encoding="utf-8-sig").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            body = line.split("#", 1)[0]
            parts = [p.strip() for p in body.split(";")]
            if len(parts) < 2:
                continue
            code_range, script_name = parts[0], parts[1]
            if ".." in code_range:
                start_hex, end_hex = code_range.split("..", 1)
                start_cp, end_cp = int(start_hex, 16), int(end_hex, 16)
            else:
                start_cp = end_cp = int(code_range, 16)
            intervals.append((start_cp, end_cp, script_name))

    intervals.sort(key=lambda item: item[0])
    starts = tuple(item[0] for item in intervals)
    ends = tuple(item[1] for item in intervals)
    names = tuple(item[2] for item in intervals)

    return UnicodeSecurityTables(
        unicode_version=parsed_version,
        confusable_map=conf_map,
        script_starts=starts,
        script_ends=ends,
        script_names=names,
    )


def get_char_script(ch: str, tables: UnicodeSecurityTables) -> str:
    """Return UAX #24 Script property name for a single Unicode character."""
    cp = ord(ch)
    idx = bisect.bisect_right(tables.script_starts, cp) - 1
    if idx >= 0 and tables.script_starts[idx] <= cp <= tables.script_ends[idx]:
        return tables.script_names[idx]
    return "Unknown"


def compute_uts39_skeleton(text: str, tables: UnicodeSecurityTables | None = None) -> str:
    """Compute the UTS #39 Section 4 confusable skeleton strictly for comparison.

    Algorithm:
        1. Normalize input to NFD.
        2. Replace each code point using the UTS #39 MA confusables mapping.
        3. Re-normalize the mapped string to NFD.
    """
    tbl = tables or load_unicode_security_tables()
    nfd = unicodedata.normalize("NFD", text.lower())
    mapped = "".join(tbl.confusable_map.get(ord(ch), ch) for ch in nfd)
    return unicodedata.normalize("NFD", mapped)


def compute_uts39_upper_casefolded_skeleton(
    text: str, tables: UnicodeSecurityTables | None = None
) -> str:
    """Compute secondary UTS #39 skeleton via uppercase mapping then case-folding.

    Addresses the known IDNA-lowercase vs UTS #39 interaction (e.g. Cyrillic
    Palochka U+04C0 maps to ``l`` in UTS #39, whereas IDNA-lowercased U+04CF maps
    to ``i``, causing ``xn--80ak6aa92e`` / ``аррӏе`` to produce ``appie`` under
    lowercase-only mapping and ``apple`` via uppercase UTS #39 mapping).
    """
    tbl = tables or load_unicode_security_tables()
    nfd_upper = unicodedata.normalize("NFD", text.upper())
    mapped = "".join(tbl.confusable_map.get(ord(ch), ch) for ch in nfd_upper)
    return unicodedata.normalize("NFD", mapped.lower())


def _is_mixed_script_set(scripts: set[str]) -> bool:
    """Determine whether a single DNS label mixes incompatible Unicode scripts."""
    meaningful = scripts - _NEUTRAL_SCRIPTS
    if len(meaningful) <= 1:
        return False
    # Legitimate coherent Japanese or Korean script combinations are not deceptive mixed-script
    return not (meaningful.issubset(_JAPANESE_SCRIPTS) or meaningful.issubset(_KOREAN_SCRIPTS))


@dataclass(frozen=True)
class _BrandSkeletonIndex:
    """Precomputed UTS #39 skeletons for fast O(1) confusable lookup."""

    full_domain_skeletons: dict[str, tuple[tuple[str, str, str], ...]]  # skel -> ((brand_id, display, domain), ...)
    label_skeletons: dict[str, tuple[tuple[str, str, str, str], ...]]  # skel -> ((brand_id, display, domain, target_label), ...)


@lru_cache(maxsize=8)
def _build_brand_skeleton_index(
    registry_version: str,
    unicode_version: str,
    domain_triples: tuple[tuple[str, str, str], ...],
    token_quads: tuple[tuple[str, str, str, str], ...],
) -> _BrandSkeletonIndex:
    _ = (registry_version, unicode_version)
    tables = load_unicode_security_tables()

    full_map: dict[str, list[tuple[str, str, str]]] = {}
    for host, brand_id, display_name in domain_triples:
        skel = compute_uts39_skeleton(host, tables)
        full_map.setdefault(skel, []).append((brand_id, display_name, host))

    label_map: dict[str, list[tuple[str, str, str, str]]] = {}
    for token, brand_id, display_name, ref_domain in token_quads:
        if len(token) < 4:
            # Short <=3-char labels are protected via full-domain skeleton matching only
            continue
        skel = compute_uts39_skeleton(token, tables)
        entry = (brand_id, display_name, ref_domain, token)
        bucket = label_map.setdefault(skel, [])
        if entry not in bucket:
            bucket.append(entry)

    return _BrandSkeletonIndex(
        full_domain_skeletons={k: tuple(v) for k, v in full_map.items()},
        label_skeletons={k: tuple(v) for k, v in label_map.items()},
    )


def analyze_idn(
    normalized_host: NormalizedHostname,
    brand_registry: LoadedBrandRegistry,
    official_domain_result: OfficialDomainResult,
) -> IdnAnalysisResult:
    """Run IDN, Punycode, UAX #24 script, and UTS #39 confusable analysis offline."""
    tables = load_unicode_security_tables()

    if not normalized_host.is_valid:
        return IdnAnalysisResult(
            status=AnalysisStatus.INVALID_INPUT,
            original_hostname=normalized_host.original_hostname,
            ascii_hostname=normalized_host.ascii_hostname,
            unicode_hostname=normalized_host.unicode_hostname,
            is_idn=normalized_host.is_idn,
            is_punycode=normalized_host.is_punycode,
            has_normalization_inconsistency=normalized_host.has_normalization_inconsistency,
            idna_error=normalized_host.idna_error,
            unicode_version=tables.unicode_version,
            limitations=[
                f"IDNA validation failed ({normalized_host.idna_error}); confusable comparison skipped."
            ],
        )

    if normalized_host.is_ip:
        return IdnAnalysisResult(
            status=AnalysisStatus.NOT_APPLICABLE,
            original_hostname=normalized_host.original_hostname,
            ascii_hostname=normalized_host.ascii_hostname,
            unicode_hostname=normalized_host.unicode_hostname,
            unicode_version=tables.unicode_version,
            limitations=["IP address literals are not Internationalised Domain Names."],
        )

    all_scripts: set[str] = set()
    label_scripts_map: dict[str, list[str]] = {}
    has_mixed_scripts = False

    for u_label in normalized_host.labels_unicode:
        lbl_scripts: set[str] = set()
        for ch in u_label:
            scr = get_char_script(ch, tables)
            if scr not in _NEUTRAL_SCRIPTS:
                lbl_scripts.add(scr)
                all_scripts.add(scr)
        label_scripts_map[u_label] = sorted(lbl_scripts)
        if _is_mixed_script_set(lbl_scripts):
            has_mixed_scripts = True

    possible_confusables: list[ConfusableMatchEvidence] = []

    # Compare UTS #39 skeletons ONLY for non-verified IDN hostnames (or normalization inconsistencies)
    if (
        official_domain_result.status != AnalysisStatus.VERIFIED
        and (normalized_host.is_idn or normalized_host.has_normalization_inconsistency)
    ):
        token_quads = tuple(
            (t.token, t.brand_id, t.display_name, t.official_reference_domain)
            for t in brand_registry.brand_tokens
        )
        skel_index = _build_brand_skeleton_index(
            brand_registry.registry_version,
            tables.unicode_version,
            brand_registry.official_domain_strings,
            token_quads,
        )
        seen_brands: set[str] = set()

        # 1. Full hostname skeleton match (catches even short-label whole-domain homographs like ѕbі.co.in)
        full_skels = {
            compute_uts39_skeleton(normalized_host.unicode_hostname, tables),
            compute_uts39_upper_casefolded_skeleton(normalized_host.unicode_hostname, tables),
        }
        for full_skel in full_skels:
            for brand_id, display_name, official_dom in skel_index.full_domain_skeletons.get(
                full_skel, ()
            ):
                if official_dom != normalized_host.ascii_hostname and brand_id not in seen_brands:
                    seen_brands.add(brand_id)
                    possible_confusables.append(
                        ConfusableMatchEvidence(
                            brand_id=brand_id,
                            display_name=display_name,
                            official_domain=official_dom,
                            hostname_label_unicode=normalized_host.unicode_hostname,
                            hostname_label_ascii=normalized_host.ascii_hostname,
                            target_label=official_dom,
                            reason_code="UTS39_FULL_HOSTNAME_CONFUSABLE",
                            detail=(
                                f"Unicode hostname '{normalized_host.unicode_hostname}' "
                                f"(ASCII '{normalized_host.ascii_hostname}') has an identical UTS #39 "
                                f"confusable skeleton to verified official domain '{official_dom}' ({display_name})."
                            ),
                        )
                    )

        # 2. Label-level and hyphen-segment skeleton match on non-ASCII labels
        for u_lbl, a_lbl in zip(normalized_host.labels_unicode, normalized_host.labels_ascii, strict=True):
            if u_lbl.isascii() and not a_lbl.startswith("xn--"):
                continue

            # Check whole label and hyphen-delimited segments
            candidate_parts = [u_lbl] + [seg for seg in u_lbl.split("-") if seg and seg != u_lbl]
            for part in candidate_parts:
                if part.isascii():
                    continue
                part_skels = (
                    compute_uts39_skeleton(part, tables),
                    compute_uts39_upper_casefolded_skeleton(part, tables),
                )
                for part_skel in dict.fromkeys(part_skels):
                    for brand_id, display_name, official_dom, target_label in skel_index.label_skeletons.get(
                        part_skel, ()
                    ):
                        if brand_id in seen_brands:
                            continue
                        seen_brands.add(brand_id)
                        reason = (
                            "UTS39_MIXED_SCRIPT_CONFUSABLE"
                            if _is_mixed_script_set(set(label_scripts_map.get(u_lbl, [])))
                            else "UTS39_WHOLE_SCRIPT_CONFUSABLE"
                        )
                        possible_confusables.append(
                            ConfusableMatchEvidence(
                                brand_id=brand_id,
                                display_name=display_name,
                                official_domain=official_dom,
                                hostname_label_unicode=u_lbl,
                                hostname_label_ascii=a_lbl,
                                target_label=target_label,
                                reason_code=reason,
                                detail=(
                                    f"IDN label '{u_lbl}' (Punycode '{a_lbl}') contains confusable "
                                    f"characters whose UTS #39 skeleton matches verified brand token "
                                    f"'{target_label}' ({display_name}, official domain '{official_dom}')."
                                ),
                            )
                        )

    limitations = [
        f"Confusable skeleton checks follow Unicode UTS #39 v{tables.unicode_version} strictly for "
        "internal comparison; the reported unicode_hostname always reflects the actual U-label.",
        "Presence of non-Latin characters or Punycode alone is not an indicator of malicious intent; "
        "legitimate internationalised domains exist worldwide.",
    ]

    status = (
        AnalysisStatus.INCONCLUSIVE
        if (has_mixed_scripts or possible_confusables or normalized_host.has_normalization_inconsistency)
        else (AnalysisStatus.VERIFIED if official_domain_result.status == AnalysisStatus.VERIFIED else AnalysisStatus.NOT_VERIFIED)
    )

    return IdnAnalysisResult(
        status=status,
        original_hostname=normalized_host.original_hostname,
        ascii_hostname=normalized_host.ascii_hostname,
        unicode_hostname=normalized_host.unicode_hostname,
        is_idn=normalized_host.is_idn,
        is_punycode=normalized_host.is_punycode,
        has_normalization_inconsistency=normalized_host.has_normalization_inconsistency,
        scripts_detected=sorted(all_scripts),
        label_scripts=label_scripts_map,
        has_mixed_scripts=has_mixed_scripts,
        is_confusable_with_verified_brand=len(possible_confusables) > 0,
        possible_confusables=possible_confusables,
        idna_error=None,
        unicode_version=tables.unicode_version,
        limitations=limitations,
    )
