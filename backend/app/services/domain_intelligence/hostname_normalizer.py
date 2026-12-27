"""IDNA-compliant hostname normalizer built on the maintained ``idna`` library.

Standards & implementation behaviour:
    * Uses the ``idna`` package (IDNA 2008 / RFC 5890–5894 with UTS #46 compatibility
      mapping for case folding and Unicode normalization on input labels).
    * Preserves the caller's verbatim ``original_hostname`` alongside both the
      ASCII A-label (Punycode) form and the Unicode U-label display form.
    * Never substitutes UTS #39 confusable skeletons for ``unicode_hostname``.
    * Detects malformed Punycode (``xn--``) payloads and normalization inconsistencies
      deterministically without network calls or unhandled exceptions.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

import idna

_ASCII_LDH_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_WS_OR_CTRL_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_FULLWIDTH_DOTS = ("\u3002", "\uff0e", "\uff61")


@dataclass(frozen=True)
class NormalizedHostname:
    """Structured result of IDNA/ASCII hostname normalization."""

    original_hostname: str
    cleaned_hostname: str
    ascii_hostname: str
    unicode_hostname: str
    labels_ascii: tuple[str, ...]
    labels_unicode: tuple[str, ...]
    is_ip: bool
    is_idn: bool
    is_punycode: bool
    is_valid: bool
    has_normalization_inconsistency: bool
    idna_error: str | None = None


def _try_canonical_ip(raw_host: str) -> str | None:
    cleaned = raw_host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if not cleaned:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def normalize_hostname(raw_hostname: str | None) -> NormalizedHostname:
    """Normalize a raw authority hostname to ASCII A-labels and Unicode U-labels."""
    if raw_hostname is None or not isinstance(raw_hostname, str):
        return NormalizedHostname(
            original_hostname="",
            cleaned_hostname="",
            ascii_hostname="",
            unicode_hostname="",
            labels_ascii=(),
            labels_unicode=(),
            is_ip=False,
            is_idn=False,
            is_punycode=False,
            is_valid=False,
            has_normalization_inconsistency=False,
            idna_error="missing_or_non_string_hostname",
        )

    original = raw_hostname
    trimmed = raw_hostname.strip()
    if not trimmed:
        return NormalizedHostname(
            original_hostname=original,
            cleaned_hostname="",
            ascii_hostname="",
            unicode_hostname="",
            labels_ascii=(),
            labels_unicode=(),
            is_ip=False,
            is_idn=False,
            is_punycode=False,
            is_valid=False,
            has_normalization_inconsistency=False,
            idna_error="empty_hostname",
        )

    # Check IP literals before DNS/IDNA processing
    ip_canonical = _try_canonical_ip(trimmed)
    if ip_canonical is not None:
        return NormalizedHostname(
            original_hostname=original,
            cleaned_hostname=ip_canonical,
            ascii_hostname=ip_canonical,
            unicode_hostname=ip_canonical,
            labels_ascii=(),
            labels_unicode=(),
            is_ip=True,
            is_idn=False,
            is_punycode=False,
            is_valid=True,
            has_normalization_inconsistency=False,
            idna_error=None,
        )

    if _WS_OR_CTRL_RE.search(trimmed):
        return NormalizedHostname(
            original_hostname=original,
            cleaned_hostname=trimmed.lower(),
            ascii_hostname="",
            unicode_hostname="",
            labels_ascii=(),
            labels_unicode=(),
            is_ip=False,
            is_idn=not trimmed.isascii(),
            is_punycode="xn--" in trimmed.lower(),
            is_valid=False,
            has_normalization_inconsistency=False,
            idna_error="whitespace_or_control_character",
        )

    # Detect non-ASCII dot separators (UTS #46 maps ideographic/fullwidth dots to '.')
    has_inconsistency = any(dot in trimmed for dot in _FULLWIDTH_DOTS)
    normalized_dots = trimmed
    for dot in _FULLWIDTH_DOTS:
        normalized_dots = normalized_dots.replace(dot, ".")

    # Strip at most one DNS root trailing dot (e.g. "paypal.com.")
    cleaned = normalized_dots[:-1] if normalized_dots.endswith(".") else normalized_dots
    if not cleaned:
        return NormalizedHostname(
            original_hostname=original,
            cleaned_hostname="",
            ascii_hostname="",
            unicode_hostname="",
            labels_ascii=(),
            labels_unicode=(),
            is_ip=False,
            is_idn=False,
            is_punycode=False,
            is_valid=False,
            has_normalization_inconsistency=has_inconsistency,
            idna_error="empty_hostname_after_trailing_dot",
        )

    # Re-check IP after stripping trailing dot (e.g. "1.2.3.4.")
    ip_after = _try_canonical_ip(cleaned)
    if ip_after is not None:
        return NormalizedHostname(
            original_hostname=original,
            cleaned_hostname=ip_after,
            ascii_hostname=ip_after,
            unicode_hostname=ip_after,
            labels_ascii=(),
            labels_unicode=(),
            is_ip=True,
            is_idn=False,
            is_punycode=False,
            is_valid=True,
            has_normalization_inconsistency=has_inconsistency,
            idna_error=None,
        )

    raw_labels = cleaned.split(".")
    if any(lbl == "" for lbl in raw_labels):
        return NormalizedHostname(
            original_hostname=original,
            cleaned_hostname=cleaned.lower(),
            ascii_hostname="",
            unicode_hostname="",
            labels_ascii=(),
            labels_unicode=(),
            is_ip=False,
            is_idn=not cleaned.isascii(),
            is_punycode="xn--" in cleaned.lower(),
            is_valid=False,
            has_normalization_inconsistency=has_inconsistency,
            idna_error="empty_label_consecutive_dots",
        )

    ascii_labels: list[str] = []
    unicode_labels: list[str] = []
    saw_punycode = False
    saw_non_ascii = not cleaned.isascii()

    for raw_label in raw_labels:
        lower_lbl = raw_label.lower()
        if raw_label.isascii():
            if lower_lbl.startswith("xn--"):
                saw_punycode = True
                if not _ASCII_LDH_LABEL_RE.match(lower_lbl):
                    return _invalid_result(
                        original,
                        cleaned,
                        saw_non_ascii,
                        True,
                        has_inconsistency,
                        f"malformed_punycode_syntax:{raw_label}",
                    )
                try:
                    decoded_u = idna.decode(lower_lbl)
                except (idna.IDNAError, UnicodeError) as exc:
                    return _invalid_result(
                        original,
                        cleaned,
                        saw_non_ascii,
                        True,
                        has_inconsistency,
                        f"invalid_punycode_decode:{exc}",
                    )
                # Verify canonical round-trip consistency
                try:
                    roundtrip_a = idna.encode(decoded_u).decode("ascii").lower()
                except (idna.IDNAError, UnicodeError):
                    roundtrip_a = lower_lbl
                    has_inconsistency = True
                if roundtrip_a != lower_lbl:
                    has_inconsistency = True
                ascii_labels.append(lower_lbl)
                unicode_labels.append(decoded_u)
            else:
                if len(lower_lbl) > 63 or not _ASCII_LDH_LABEL_RE.match(lower_lbl):
                    return _invalid_result(
                        original,
                        cleaned,
                        saw_non_ascii,
                        saw_punycode,
                        has_inconsistency,
                        f"invalid_ascii_label:{raw_label}",
                    )
                ascii_labels.append(lower_lbl)
                unicode_labels.append(lower_lbl)
        else:
            # Non-ASCII Unicode label: encode via IDNA 2008 + UTS #46 compatibility mapping
            try:
                encoded_a = idna.encode(raw_label, uts46=True).decode("ascii").lower()
            except (idna.IDNAError, UnicodeError) as exc:
                return _invalid_result(
                    original,
                    cleaned,
                    True,
                    saw_punycode,
                    has_inconsistency,
                    f"invalid_idna_label:{exc}",
                )
            if len(encoded_a) > 63 or not _ASCII_LDH_LABEL_RE.match(encoded_a):
                return _invalid_result(
                    original,
                    cleaned,
                    True,
                    encoded_a.startswith("xn--"),
                    has_inconsistency,
                    f"invalid_encoded_idna_label:{encoded_a}",
                )
            if encoded_a.startswith("xn--"):
                saw_punycode = True
                try:
                    canonical_u = idna.decode(encoded_a)
                except (idna.IDNAError, UnicodeError) as exc:
                    return _invalid_result(
                        original,
                        cleaned,
                        True,
                        True,
                        has_inconsistency,
                        f"invalid_idna_roundtrip:{exc}",
                    )
            else:
                canonical_u = encoded_a
                # Non-ASCII input collapsed cleanly to pure ASCII under UTS #46 (e.g. fullwidth Latin)
                has_inconsistency = True

            if canonical_u != raw_label.lower():
                has_inconsistency = True
            ascii_labels.append(encoded_a)
            unicode_labels.append(canonical_u)

    ascii_host = ".".join(ascii_labels)
    unicode_host = ".".join(unicode_labels)
    if len(ascii_host) > 253:
        return _invalid_result(
            original,
            cleaned,
            saw_non_ascii,
            saw_punycode,
            has_inconsistency,
            "ascii_hostname_exceeds_253_chars",
        )

    is_idn = saw_non_ascii or saw_punycode or (ascii_host != unicode_host)
    return NormalizedHostname(
        original_hostname=original,
        cleaned_hostname=cleaned,
        ascii_hostname=ascii_host,
        unicode_hostname=unicode_host,
        labels_ascii=tuple(ascii_labels),
        labels_unicode=tuple(unicode_labels),
        is_ip=False,
        is_idn=is_idn,
        is_punycode=saw_punycode,
        is_valid=True,
        has_normalization_inconsistency=has_inconsistency,
        idna_error=None,
    )


def _invalid_result(
    original: str,
    cleaned: str,
    is_idn: bool,
    is_punycode: bool,
    has_inconsistency: bool,
    error: str,
) -> NormalizedHostname:
    return NormalizedHostname(
        original_hostname=original,
        cleaned_hostname=cleaned,
        ascii_hostname="",
        unicode_hostname="",
        labels_ascii=(),
        labels_unicode=(),
        is_ip=False,
        is_idn=is_idn,
        is_punycode=is_punycode,
        is_valid=False,
        has_normalization_inconsistency=has_inconsistency,
        idna_error=error,
    )
