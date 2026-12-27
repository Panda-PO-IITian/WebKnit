"""Consent verification and sensitive-query-parameter privacy gate for third-party URL sharing.

Mandatory rules (Block 8 Section 4):
    * Third-party threat-intelligence lookups require explicit
      ``third_party_url_sharing_consent = True``.
    * Generic live-check flags do NOT imply third-party URL sharing consent.
    * Before sharing any URL externally, inspect query parameter names AND
      embedded credential/token patterns for sensitive fields (``token``,
      ``access_token``, ``refresh_token``, ``session``, ``sessionid``,
      ``password``, ``email``, ``auth``, ``reset``, ``api_key``, ``secret``,
      ``jwt``, ``otp``, ``code``, ``sig``, etc.).
    * When sensitive parameters are detected, NEVER send the complete URL and
      NEVER silently strip parameters to fake an exact-URL lookup; return an
      explicit ``privacy_skipped_sensitive_url`` decision instead.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

_SENSITIVE_PARAM_EXACT: frozenset[str] = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "csrf",
        "csrf_token",
        "xsrf",
        "session",
        "sessionid",
        "session_id",
        "sid",
        "phpsessid",
        "jsessionid",
        "password",
        "passwd",
        "pwd",
        "pass",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "key",
        "auth",
        "authorization",
        "bearer",
        "jwt",
        "email",
        "mail",
        "user_email",
        "reset",
        "reset_token",
        "recovery_token",
        "otp",
        "pin",
        "ssn",
        "code",
        "oauth_token",
        "signature",
        "sig",
        "x-amz-security-token",
        "x-amz-signature",
        "x-amz-credential",
    }
)

_SENSITIVE_PARAM_SUBSTRINGS: tuple[str, ...] = (
    "token",
    "secret",
    "passwd",
    "password",
    "session",
    "apikey",
    "api_key",
    "credential",
    "auth",
    "reset",
    "email",
    "private_key",
    "jwt",
)

_JWT_VALUE_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{3,}$")
_EMAIL_VALUE_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@dataclass(frozen=True)
class PrivacyGateDecision:
    """Outcome of checking consent and sensitive URL parameter safeguards."""

    allowed: bool
    status: str  # "allowed", "consent_required", "privacy_skipped_sensitive_url", "invalid_url"
    sensitive_parameters: tuple[str, ...] = ()
    message: str = ""
    sanitized_url_for_lookup: str | None = None


def detect_sensitive_query_parameters(raw_url: str) -> list[str]:
    """Return sorted names of sensitive credential/PII-bearing parameters found in ``raw_url``."""
    try:
        parts = urlsplit(raw_url.strip())
    except ValueError:
        return []

    detected: list[str] = []
    if "@" in parts.netloc:
        detected.append("url_userinfo_credentials")

    if parts.query:
        for param_name, param_val in parse_qsl(parts.query, keep_blank_values=True):
            norm_name = param_name.strip().lower()
            if not norm_name:
                continue
            is_sensitive_name = norm_name in _SENSITIVE_PARAM_EXACT or any(
                sub in norm_name for sub in _SENSITIVE_PARAM_SUBSTRINGS
            )
            is_sensitive_value = bool(
                param_val
                and (
                    _JWT_VALUE_RE.match(param_val.strip())
                    or _EMAIL_VALUE_RE.match(param_val.strip())
                )
            )
            if (is_sensitive_name or is_sensitive_value) and norm_name not in detected:
                detected.append(norm_name)

    return sorted(detected)


def evaluate_third_party_privacy_gate(
    raw_url: str,
    *,
    third_party_url_sharing_consent: bool,
) -> PrivacyGateDecision:
    """Enforce explicit user consent AND sensitive-parameter blocking before external sharing."""
    if not third_party_url_sharing_consent:
        return PrivacyGateDecision(
            allowed=False,
            status="consent_required",
            message=(
                "External threat-intelligence checks require explicit "
                "third_party_url_sharing_consent=true because the submitted URL must be shared "
                "with external providers."
            ),
        )

    sensitive = detect_sensitive_query_parameters(raw_url)
    if sensitive:
        return PrivacyGateDecision(
            allowed=False,
            status="privacy_skipped_sensitive_url",
            sensitive_parameters=tuple(sensitive),
            message=(
                "WebKnit skipped external threat-intelligence sharing because this URL contains "
                f"likely sensitive parameter(s) ({', '.join(sensitive)}). Remove private tokens, "
                "passwords, or personal parameters before requesting third-party URL checks."
            ),
        )

    # Strip fragment locally (fragments are never sent over HTTP) while keeping exact URL intact
    try:
        parts = urlsplit(raw_url.strip())
        clean_lookup_url = parts._replace(fragment="").geturl()
    except ValueError:
        return PrivacyGateDecision(
            allowed=False,
            status="invalid_url",
            message="Submitted URL could not be parsed safely for external lookup.",
        )

    return PrivacyGateDecision(
        allowed=True,
        status="allowed",
        sanitized_url_for_lookup=clean_lookup_url,
        message="Explicit third-party sharing consent granted and no sensitive parameters detected.",
    )
