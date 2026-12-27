"""Single-source-of-truth offline URL feature extractor for WebKnit.

This exact module is used across offline dataset preparation, training,
validation, held-out testing, and future production inference so training-serving
skew is structurally impossible.

Security notice:
    All URLs are processed strictly offline as inert strings. Zero DNS lookups,
    HTTP requests, or browser visits are ever performed here.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable

import numpy as np
import pandas as pd

from ml.data.url_normalization import NormalizedURL, normalize_url
from ml.features.feature_schema import (
    FEATURE_DTYPES,
    FEATURE_NAMES,
    KNOWN_URL_SHORTENERS,
    SUSPICIOUS_URL_KEYWORDS,
)

_PERCENT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")
_LONG_HEX_RUN_RE = re.compile(r"(?:^|[^0-9a-fA-F])[0-9a-fA-F]{16,}(?:$|[^0-9a-fA-F])")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_HOST_TOKEN_SPLIT_RE = re.compile(r"[.\-]+")
_QUERY_SPLIT_RE = re.compile(r"[&;]")
_KEYWORD_SET: frozenset[str] = frozenset(SUSPICIOUS_URL_KEYWORDS)
_COMPOUND_KEYWORDS: tuple[str, ...] = tuple(k for k in SUSPICIOUS_URL_KEYWORDS if "-" in k)
_SPECIAL_CHARS: tuple[str, ...] = ("@", "-", "_", "?", "=", "&", "%", "~", "+")


def _shannon_entropy(text: str) -> float:
    """Compute Shannon character entropy in bits (0.0 for empty strings)."""
    n = len(text)
    if n == 0:
        return 0.0
    counts = Counter(text)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return float(ent)


def _strip_scheme_prefix(raw_stripped: str, parsed: NormalizedURL) -> str:
    """Return the scheme-stripped URL body so http:// vs https:// does not leak into character features."""
    if parsed.has_explicit_scheme and "://" in raw_stripped:
        return raw_stripped.split("://", 1)[1]
    if raw_stripped.startswith("//"):
        return raw_stripped[2:]
    return raw_stripped


def _count_keyword_hits(text_lower: str, split_pattern: re.Pattern[str]) -> int:
    """Count distinct SUSPICIOUS_URL_KEYWORDS tokens in ``text_lower``."""
    if not text_lower:
        return 0
    tokens = set(split_pattern.split(text_lower))
    hits = len(tokens & _KEYWORD_SET)
    # Also check compound hyphenated keywords such as 'wp-admin' and 'wp-includes'
    for kw in _COMPOUND_KEYWORDS:
        if kw in text_lower:
            hits += 1
    return hits


def extract_features_from_parsed(parsed: NormalizedURL) -> dict[str, int | float]:
    """Compute the exact ``url_features_v1`` dictionary from an already-parsed ``NormalizedURL``."""
    raw_stripped = parsed.original_url.strip()
    body = _strip_scheme_prefix(raw_stripped, parsed)
    body_len = len(body)

    # Scheme-stripped URL length guarantees 100% invariance between http:// and https://
    # so linear models cannot reconstruct excluded `is_https` via length-sum residuals.
    url_length = body_len
    hostname = parsed.hostname
    hostname_length = len(hostname)
    path = parsed.path
    path_length = len(path)
    query = parsed.query
    query_length = len(query)
    fragment = parsed.fragment
    fragment_length = len(fragment)

    path_segment_count = len([seg for seg in path.split("/") if seg]) if path else 0
    if parsed.is_ip or not hostname:
        hostname_label_count = 0
        max_hostname_label_length = 0
        avg_hostname_label_length = 0.0
    else:
        labels = hostname.split(".")
        hostname_label_count = len(labels)
        label_lens = [len(lbl) for lbl in labels]
        max_hostname_label_length = max(label_lens)
        avg_hostname_label_length = float(sum(label_lens) / hostname_label_count)

    subdomain_count = int(parsed.subdomain_count)
    query_param_count = len([p for p in _QUERY_SPLIT_RE.split(query) if p]) if query else 0
    path_to_url_ratio = float(min(1.0, path_length / body_len)) if body_len > 0 else 0.0

    # Group B — Character features on scheme-stripped URL body
    url_digit_count = sum(ch.isdigit() for ch in body)
    hostname_digit_count = sum(ch.isdigit() for ch in hostname)
    url_digit_ratio = float(url_digit_count / body_len) if body_len > 0 else 0.0
    hostname_digit_ratio = (
        float(hostname_digit_count / hostname_length) if hostname_length > 0 else 0.0
    )
    url_hyphen_count = body.count("-")
    url_dot_count = body.count(".")
    special_char_count = sum(body.count(ch) for ch in _SPECIAL_CHARS)
    at_symbol_count = body.count("@")
    double_slash_in_path = 1 if ("//" in path or "//" in query) else 0
    percent_encoded_count = len(_PERCENT_HEX_RE.findall(body))

    # Group C — Hostname and domain features
    is_ip_host = 1 if parsed.is_ip else 0
    is_punycode = 1 if parsed.is_punycode else 0
    hostname_hyphen_count = hostname.count("-")
    hostname_entropy = _shannon_entropy(hostname)
    url_entropy = _shannon_entropy(body)
    has_explicit_port = 1 if parsed.has_explicit_port else 0
    public_suffix_length = len(parsed.suffix)
    registrable_domain_length = len(parsed.registrable_domain)

    # Group D — URL-pattern indicators
    host_path_query_lower = f"{hostname}{path}?{query}".lower() if query else f"{hostname}{path}".lower()
    suspicious_keyword_count = _count_keyword_hits(host_path_query_lower, _TOKEN_SPLIT_RE)
    suspicious_keyword_in_host = _count_keyword_hits(hostname.lower(), _HOST_TOKEN_SPLIT_RE)
    is_known_shortener = 1 if parsed.registrable_domain in KNOWN_URL_SHORTENERS else 0
    host_and_path = f"{hostname}{path}"
    has_hex_or_long_encoded_run = (
        1 if (percent_encoded_count >= 3 or bool(_LONG_HEX_RUN_RE.search(host_and_path))) else 0
    )
    subdomain_to_host_ratio = (
        float(min(1.0, len(parsed.subdomain) / hostname_length)) if hostname_length > 0 else 0.0
    )
    has_brand_like_subdomain_depth = (
        1 if (subdomain_count >= 2 and hostname_length >= 25 and hostname_hyphen_count >= 1) else 0
    )

    return {
        "url_length": url_length,
        "hostname_length": hostname_length,
        "path_length": path_length,
        "query_length": query_length,
        "fragment_length": fragment_length,
        "path_segment_count": path_segment_count,
        "hostname_label_count": hostname_label_count,
        "subdomain_count": subdomain_count,
        "query_param_count": query_param_count,
        "path_to_url_ratio": path_to_url_ratio,
        "url_digit_count": url_digit_count,
        "hostname_digit_count": hostname_digit_count,
        "url_digit_ratio": url_digit_ratio,
        "hostname_digit_ratio": hostname_digit_ratio,
        "url_hyphen_count": url_hyphen_count,
        "url_dot_count": url_dot_count,
        "special_char_count": special_char_count,
        "at_symbol_count": at_symbol_count,
        "double_slash_in_path": double_slash_in_path,
        "percent_encoded_count": percent_encoded_count,
        "is_ip_host": is_ip_host,
        "is_punycode": is_punycode,
        "hostname_hyphen_count": hostname_hyphen_count,
        "max_hostname_label_length": max_hostname_label_length,
        "avg_hostname_label_length": avg_hostname_label_length,
        "hostname_entropy": hostname_entropy,
        "url_entropy": url_entropy,
        "has_explicit_port": has_explicit_port,
        "public_suffix_length": public_suffix_length,
        "registrable_domain_length": registrable_domain_length,
        "suspicious_keyword_count": suspicious_keyword_count,
        "suspicious_keyword_in_host": suspicious_keyword_in_host,
        "is_known_shortener": is_known_shortener,
        "has_hex_or_long_encoded_run": has_hex_or_long_encoded_run,
        "subdomain_to_host_ratio": subdomain_to_host_ratio,
        "has_brand_like_subdomain_depth": has_brand_like_subdomain_depth,
    }


def extract_url_features(raw_url: str | None) -> dict[str, int | float]:
    """Extract the canonical ``url_features_v1`` dictionary directly from a raw URL string."""
    return extract_features_from_parsed(normalize_url(raw_url))


def extract_url_feature_vector(raw_url: str | None) -> np.ndarray:
    """Return a 1D ``float32`` feature vector in exact ``FEATURE_NAMES`` order."""
    feats = extract_url_features(raw_url)
    return np.array([feats[name] for name in FEATURE_NAMES], dtype=np.float32)


def extract_features_dataframe(urls: Iterable[str | None]) -> pd.DataFrame:
    """Extract a validated, compactly typed DataFrame of ``url_features_v1`` for a batch of URLs."""
    rows = [extract_url_features(u) for u in urls]
    if not rows:
        return pd.DataFrame(
            {name: pd.Series(dtype=FEATURE_DTYPES[name]) for name in FEATURE_NAMES}
        )
    df = pd.DataFrame(rows, columns=list(FEATURE_NAMES))
    for name, dtype in FEATURE_DTYPES.items():
        df[name] = df[name].astype(dtype)
    return df


def extract_diagnostic_is_https(urls: Iterable[str | None]) -> np.ndarray:
    """Extract raw ``is_https`` indicator ONLY for pre-training bias auditing and subgroup slicing.

    This diagnostic attribute is explicitly excluded from ``url_features_v1`` model inputs.
    """
    return np.array(
        [
            1 if (isinstance(u, str) and u.strip().lower().startswith("https://")) else 0
            for u in urls
        ],
        dtype=np.int32,
    )
