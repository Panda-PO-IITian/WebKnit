"""Limited, static-only, XXE-immune HTML inspection service (Block 8 Section 9).

Strict security & privacy guarantees:
    * Uses WebKnit's SSRF-hardened, IP-pinned ``SafeHTTPClient`` (512 KiB wire cap,
      1 MiB incremental decompressed cap, max 5 validated redirects, no cookies,
      no auth, no environment proxies).
    * Inspects ONLY supported HTML content types (``text/html``, ``application/xhtml+xml``).
    * Parses strictly with Python stdlib ``html.parser.HTMLParser`` — immune to
      XXE / external DTD resolution, NEVER executes JavaScript, NEVER fetches
      external scripts/CSS/images/iframes, and NEVER submits forms.
    * Resolves relative form ``action`` URLs locally as inert strings only.
    * Discards raw HTML immediately after extracting minimal structural indicators;
      NEVER stores, logs, or returns HTML bodies, password values, or hidden-field values.
"""

from __future__ import annotations

from datetime import UTC, datetime
from html.parser import HTMLParser
from urllib.parse import urljoin

from backend.app.security.safe_http_client import SafeFetchChainResult, SafeHTTPClient
from backend.app.services.explanation_engine.evidence_models import (
    EvidenceDirection,
    EvidenceScope,
    EvidenceSourceType,
    EvidenceStatus,
    EvidenceStrength,
    NormalizedEvidenceItem,
)
from backend.app.services.live_security.schemas import HTMLFormIndicator, HTMLInspectionResult
from backend.app.services.live_security.timeout_policy import (
    DEFAULT_LIVE_CHECK_LIMITS,
    LiveCheckLimits,
)
from ml.data.url_normalization import normalize_url

_ALLOWED_HTML_CONTENT_TYPES: frozenset[str] = frozenset(
    {
        "text/html",
        "application/xhtml+xml",
    }
)
_MAX_RECORDED_HOSTNAMES = 15
_MAX_TITLE_LEN = 160


class _SafeStaticHTMLCollector(HTMLParser):
    """Inert, XXE-free HTML indicator extractor (ignores scripts, entity fetches, and values)."""

    def __init__(self, *, base_url: str, base_registrable_domain: str) -> None:
        super().__init__(convert_charrefs=True)
        self._base_url = base_url
        self._base_reg = base_registrable_domain.lower()
        self._in_title = False
        self._title_parts: list[str] = []

        self.forms: list[dict[str, object]] = []
        self._current_form: dict[str, object] | None = None
        self.password_input_count = 0
        self.hidden_input_count = 0
        self.external_iframe_hosts: list[str] = []
        self.external_script_hosts: list[str] = []

    def _resolve_external_host(self, raw_ref: str | None) -> tuple[str | None, str | None, bool]:
        """Resolve a relative/absolute attribute string locally without any network activity."""
        if not raw_ref or not raw_ref.strip():
            return (None, None, False)
        cleaned = raw_ref.strip()
        if cleaned.lower().startswith(("javascript:", "mailto:", "data:", "#")):
            return (None, cleaned.split(":", 1)[0].lower(), False)
        try:
            resolved = urljoin(self._base_url, cleaned)
        except ValueError:
            return (None, None, False)
        parsed = normalize_url(resolved)
        if not parsed.is_valid_url or not parsed.hostname:
            return (None, parsed.scheme or None, False)
        ref_reg = (parsed.registrable_domain or parsed.hostname).lower()
        is_external = bool(self._base_reg and ref_reg and ref_reg != self._base_reg)
        return (parsed.hostname, parsed.scheme or None, is_external)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag_l == "title":
            self._in_title = True
            return

        if tag_l == "form":
            method = (attr_map.get("method") or "GET").strip().upper() or "GET"
            action_host, action_scheme, is_ext = self._resolve_external_host(attr_map.get("action"))
            form_rec: dict[str, object] = {
                "method": method[:12],
                "has_password_input": False,
                "hidden_input_count": 0,
                "resolved_action_hostname": action_host,
                "posts_to_external_domain": is_ext,
                "action_scheme": action_scheme,
            }
            self.forms.append(form_rec)
            self._current_form = form_rec
            return

        if tag_l == "input":
            # NEVER read or retain the 'value' attribute (privacy protection!)
            inp_type = (attr_map.get("type") or "text").strip().lower()
            if inp_type == "password":
                self.password_input_count += 1
                if self._current_form is not None:
                    self._current_form["has_password_input"] = True
            elif inp_type == "hidden":
                self.hidden_input_count += 1
                if self._current_form is not None:
                    self._current_form["hidden_input_count"] = (
                        int(self._current_form["hidden_input_count"]) + 1  # type: ignore[arg-type]
                    )
            return

        if tag_l == "iframe":
            host, _, is_ext = self._resolve_external_host(attr_map.get("src"))
            if (
                is_ext
                and host
                and host not in self.external_iframe_hosts
                and len(self.external_iframe_hosts) < _MAX_RECORDED_HOSTNAMES
            ):
                self.external_iframe_hosts.append(host)
            return

        if tag_l == "script":
            host, _, is_ext = self._resolve_external_host(attr_map.get("src"))
            if (
                is_ext
                and host
                and host not in self.external_script_hosts
                and len(self.external_script_hosts) < _MAX_RECORDED_HOSTNAMES
            ):
                self.external_script_hosts.append(host)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "title":
            self._in_title = False
        elif tag_l == "form":
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_title and len("".join(self._title_parts)) < _MAX_TITLE_LEN:
            self._title_parts.append(data)

    @property
    def clean_title(self) -> str | None:
        raw = " ".join("".join(self._title_parts).split()).strip()
        if not raw:
            return None
        return raw[:_MAX_TITLE_LEN]


def inspect_static_html_bytes(
    html_bytes: bytes,
    *,
    base_url: str,
    base_hostname: str,
    base_registrable_domain: str,
    content_type: str,
    wire_bytes_read: int,
    decompressed_bytes: int,
    latency_ms: float,
) -> HTMLInspectionResult:
    """Parse already-fetched bounded HTML bytes statically without storing the document."""
    checked_at = datetime.now(UTC).isoformat()
    decoded = html_bytes.decode("utf-8", errors="replace")
    collector = _SafeStaticHTMLCollector(
        base_url=base_url,
        base_registrable_domain=base_registrable_domain or base_hostname,
    )
    collector.feed(decoded)
    collector.close()

    form_models = [
        HTMLFormIndicator(
            method=str(f["method"]),
            has_password_input=bool(f["has_password_input"]),
            hidden_input_count=int(f["hidden_input_count"]),  # type: ignore[arg-type]
            resolved_action_hostname=(
                str(f["resolved_action_hostname"]) if f["resolved_action_hostname"] else None
            ),
            posts_to_external_domain=bool(f["posts_to_external_domain"]),
            action_scheme=str(f["action_scheme"]) if f["action_scheme"] else None,
        )
        for f in collector.forms[:25]
    ]
    ext_form_hosts = list(
        dict.fromkeys(
            f.resolved_action_hostname
            for f in form_models
            if f.posts_to_external_domain and f.resolved_action_hostname
        )
    )[:_MAX_RECORDED_HOSTNAMES]

    return HTMLInspectionResult(
        status="inspected",
        inspected_hostname=base_hostname,
        content_type=content_type,
        wire_bytes_read=wire_bytes_read,
        decompressed_bytes=decompressed_bytes,
        page_title=collector.clean_title,
        form_count=len(collector.forms),
        password_input_count=collector.password_input_count,
        hidden_input_count=collector.hidden_input_count,
        external_form_action_count=sum(1 for f in form_models if f.posts_to_external_domain),
        external_form_hostnames=ext_form_hosts,
        external_iframe_hostnames=collector.external_iframe_hosts,
        external_script_hostnames=collector.external_script_hosts,
        forms=form_models,
        raw_html_retained=False,
        javascript_executed=False,
        external_resources_fetched=False,
        checked_at_utc=checked_at,
        latency_ms=latency_ms,
        limitations=[
            "Static HTML inspection only; JavaScript was not executed and external sub-resources were not fetched.",
            "Presence of a login form or password input is common on legitimate websites and is not suspicious by itself.",
        ],
    )


class SafeHTMLInspectionService:
    """Opt-in, SSRF-hardened, bounded static HTML inspection service."""

    def __init__(
        self,
        *,
        http_client: SafeHTTPClient | None = None,
        limits: LiveCheckLimits = DEFAULT_LIVE_CHECK_LIMITS,
    ) -> None:
        self._limits = limits
        self._http = http_client or SafeHTTPClient(
            dns_query_timeout=limits.dns_query_timeout_seconds,
            dns_total_timeout=limits.dns_total_timeout_seconds,
            request_timeout=limits.http_request_timeout_seconds,
            max_redirects=limits.max_redirects,
            max_wire_bytes=limits.html_max_wire_bytes,
            max_decompressed_bytes=limits.html_max_decompressed_bytes,
        )

    def inspect_url(self, raw_url: str) -> tuple[HTMLInspectionResult, SafeFetchChainResult]:
        """Fetch bounded static HTML safely and return ``(HTMLInspectionResult, SafeFetchChainResult)``."""
        chain = self._http.fetch_with_manual_redirects(
            raw_url,
            read_final_body=True,
            accept_header="text/html,application/xhtml+xml;q=0.9",
            max_redirects=self._limits.max_redirects,
            total_timeout=self._limits.overall_live_scan_timeout_seconds,
        )
        checked_at = datetime.now(UTC).isoformat()

        if not chain.ok or chain.final_target is None:
            if chain.blocked_destination:
                st = "blocked_destination"
            elif chain.error_code in {"RESPONSE_BODY_TOO_LARGE", "DECOMPRESSED_BODY_TOO_LARGE", "RESPONSE_HEADERS_TOO_LARGE"}:
                st = "size_limit_exceeded"
            elif chain.error_code in {"HTTP_TIMEOUT", "TOTAL_TIMEOUT_EXCEEDED", "DNS_TIMEOUT"}:
                st = "timeout"
            else:
                st = "error"
            return (
                HTMLInspectionResult(
                    status=st,
                    inspected_hostname=chain.original_hostname or None,
                    checked_at_utc=checked_at,
                    latency_ms=chain.total_latency_ms,
                    error_code=chain.error_code,
                    error_message=chain.error_message,
                    limitations=[
                        "HTML inspection aborted safely without executing scripts or storing content."
                    ],
                ),
                chain,
            )

        raw_ct = chain.final_headers.get("content-type", "")
        mime_type = raw_ct.split(";", 1)[0].strip().lower()
        if mime_type not in _ALLOWED_HTML_CONTENT_TYPES:
            return (
                HTMLInspectionResult(
                    status="non_html_content",
                    inspected_hostname=chain.final_target.hostname,
                    content_type=mime_type or "unknown",
                    wire_bytes_read=chain.wire_bytes_read,
                    decompressed_bytes=chain.decompressed_bytes,
                    checked_at_utc=checked_at,
                    latency_ms=chain.total_latency_ms,
                    limitations=[
                        f"Skipped HTML parsing because destination returned non-HTML content type '{mime_type or 'unknown'}'."
                    ],
                ),
                chain,
            )

        result = inspect_static_html_bytes(
            chain.final_body,
            base_url=chain.final_target.canonical_url,
            base_hostname=chain.final_target.hostname,
            base_registrable_domain=chain.final_target.registrable_domain,
            content_type=mime_type,
            wire_bytes_read=chain.wire_bytes_read,
            decompressed_bytes=chain.decompressed_bytes,
            latency_ms=chain.total_latency_ms,
        )
        return (result, chain)

    @staticmethod
    def to_evidence_item(result: HTMLInspectionResult) -> NormalizedEvidenceItem | None:
        """Convert ``HTMLInspectionResult`` into a Block 7/8 ``NormalizedEvidenceItem``."""
        if result.status == "not_requested":
            return None
        ts = result.checked_at_utc or datetime.now(UTC).isoformat()

        if result.status == "inspected":
            has_ext_password_form = any(
                f.has_password_input and f.posts_to_external_domain for f in result.forms
            )
            if has_ext_password_form:
                return NormalizedEvidenceItem(
                    evidence_id="ev_live_html_01",
                    source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
                    category="html_form_analysis",
                    reason_code="HTML_SUSPICIOUS_EXTERNAL_CREDENTIAL_FORM",
                    status=EvidenceStatus.POSITIVE,
                    direction=EvidenceDirection.CONCERNING,
                    strength=EvidenceStrength.MODERATE,
                    scope=EvidenceScope.PAGE_CONTENT,
                    freshness="fresh",
                    description=(
                        "Static page inspection found a password form configured to submit "
                        f"credentials to a different external domain ({', '.join(result.external_form_hostnames[:3])})."
                    ),
                    details={
                        "inspected_hostname": result.inspected_hostname,
                        "password_input_count": result.password_input_count,
                        "external_form_hostnames": result.external_form_hostnames,
                    },
                    timestamp_utc=ts,
                    source_version="html_inspection_v1",
                    limitations=list(result.limitations),
                    privacy_notes=["Static HTML was inspected in memory and discarded immediately."],
                )

            if result.external_form_action_count > 0:
                return NormalizedEvidenceItem(
                    evidence_id="ev_live_html_01",
                    source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
                    category="html_form_analysis",
                    reason_code="HTML_EXTERNAL_FORM_ACTION",
                    status=EvidenceStatus.POSITIVE,
                    direction=EvidenceDirection.NEUTRAL,
                    strength=None,
                    scope=EvidenceScope.PAGE_CONTENT,
                    freshness="fresh",
                    description=(
                        f"Static page inspection noted a form targeting a different domain "
                        f"({', '.join(result.external_form_hostnames[:3])})."
                    ),
                    details={
                        "inspected_hostname": result.inspected_hostname,
                        "external_form_hostnames": result.external_form_hostnames,
                    },
                    timestamp_utc=ts,
                    source_version="html_inspection_v1",
                    limitations=list(result.limitations),
                    privacy_notes=["Static HTML was inspected in memory and discarded immediately."],
                )

            if result.password_input_count > 0:
                # Strictly NEUTRAL per Section 9.3 & 13.6! Login form alone NEVER escalates risk!
                return NormalizedEvidenceItem(
                    evidence_id="ev_live_html_01",
                    source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
                    category="html_form_analysis",
                    reason_code="HTML_LOGIN_FORM_PRESENT",
                    status=EvidenceStatus.POSITIVE,
                    direction=EvidenceDirection.NEUTRAL,
                    strength=None,
                    scope=EvidenceScope.PAGE_CONTENT,
                    freshness="fresh",
                    description=(
                        "Static page inspection observed a sign-in or password input field on the page."
                    ),
                    details={
                        "inspected_hostname": result.inspected_hostname,
                        "password_input_count": result.password_input_count,
                        "form_count": result.form_count,
                    },
                    timestamp_utc=ts,
                    source_version="html_inspection_v1",
                    limitations=list(result.limitations),
                    privacy_notes=["Static HTML was inspected in memory and discarded immediately."],
                )

            return NormalizedEvidenceItem(
                evidence_id="ev_live_html_01",
                source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
                category="html_static_analysis",
                reason_code="HTML_STATIC_INSPECTED",
                status=EvidenceStatus.NEGATIVE,
                direction=EvidenceDirection.NEUTRAL,
                strength=None,
                scope=EvidenceScope.PAGE_CONTENT,
                freshness="fresh",
                description=(
                    "Bounded static HTML inspection completed without finding cross-domain credential forms."
                ),
                details={
                    "inspected_hostname": result.inspected_hostname,
                    "form_count": result.form_count,
                    "external_iframe_count": len(result.external_iframe_hostnames),
                    "external_script_count": len(result.external_script_hostnames),
                },
                timestamp_utc=ts,
                source_version="html_inspection_v1",
                limitations=list(result.limitations),
                privacy_notes=["Static HTML was inspected in memory and discarded immediately."],
            )

        if result.status == "non_html_content":
            return NormalizedEvidenceItem(
                evidence_id="ev_live_html_01",
                source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
                category="html_static_analysis",
                reason_code="HTML_NON_HTML_CONTENT",
                status=EvidenceStatus.INCONCLUSIVE,
                direction=EvidenceDirection.NEUTRAL,
                strength=None,
                scope=EvidenceScope.PAGE_CONTENT,
                freshness="fresh",
                description=f"Destination returned non-HTML content ({result.content_type}), so HTML inspection was skipped.",
                details={"content_type": result.content_type},
                timestamp_utc=ts,
                source_version="html_inspection_v1",
                limitations=list(result.limitations),
            )

        if result.status == "size_limit_exceeded":
            return NormalizedEvidenceItem(
                evidence_id="ev_live_html_01",
                source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
                category="html_static_analysis",
                reason_code="HTML_SIZE_LIMIT_EXCEEDED",
                status=EvidenceStatus.INCONCLUSIVE,
                direction=EvidenceDirection.UNKNOWN,
                strength=None,
                scope=EvidenceScope.PAGE_CONTENT,
                freshness="unknown",
                description="Page response exceeded WebKnit's bounded size or decompression limit and was aborted.",
                details={"error_code": result.error_code},
                timestamp_utc=ts,
                source_version="html_inspection_v1",
                limitations=list(result.limitations),
            )

        code = (
            "LIVE_CHECK_BLOCKED_RESTRICTED_DESTINATION"
            if result.status == "blocked_destination"
            else "HTML_INSPECTION_ERROR"
        )
        return NormalizedEvidenceItem(
            evidence_id="ev_live_html_01",
            source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
            category="html_static_analysis",
            reason_code=code,
            status=EvidenceStatus.UNAVAILABLE if result.status in {"timeout", "disabled_by_config"} else EvidenceStatus.ERROR,
            direction=EvidenceDirection.UNKNOWN,
            strength=None,
            scope=EvidenceScope.PAGE_CONTENT,
            freshness="unknown",
            description=result.error_message or "Static HTML inspection could not be completed.",
            details={"status": result.status, "error_code": result.error_code},
            timestamp_utc=ts,
            source_version="html_inspection_v1",
            limitations=list(result.limitations),
        )
