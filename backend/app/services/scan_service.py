"""Core URL scan orchestrator combining offline ML, Domain Intelligence, opt-in live checks, and synthesis.

Critical architectural invariants:
    1. ML inference (``InferenceService``) and Domain Intelligence (``DomainService``)
       execute strictly independently and are returned unmodified in separate sections.
    2. Block 8 live security checks (``LiveSecurityOrchestrator``) are strictly opt-in
       and disabled by default. When no live check is requested, ZERO outbound network
       activity occurs.
    3. Evidence synthesis (``ExplanationEngineService``) consumes all independent evidence
       blocks downstream under ``risk_policy_v2`` to produce one ``final_assessment``,
       one natural-English ``explanation``, user-safe evidence summaries, and a safe
       ``recommended_action``.
    4. Batch scans enforce a stricter upper bound (``live_max_batch_size``, default 5)
       when any live check is requested, while preserving max 20 for offline batches.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from datetime import UTC, datetime

from backend.app.core.config import Settings
from backend.app.core.exceptions import ErrorCode, WebKnitAPIError
from backend.app.core.logging import sanitize_hostname_for_log
from backend.app.schemas.common import ComponentStatus, ScanExecutionStatus
from backend.app.schemas.scan import (
    SCORE_SEMANTICS_UNCALIBRATED,
    BatchScanItemResult,
    BatchURLScanResponse,
    ScanMetadata,
    ScanTimings,
    URLScanResponse,
)
from backend.app.services.domain_service import DomainService
from backend.app.services.explanation_engine.evidence_models import NormalizedEvidenceItem
from backend.app.services.explanation_engine.service import ExplanationEngineService
from backend.app.services.explanation_engine.verdict_schemas import ResearcherInspectionRecord
from backend.app.services.inference_service import InferenceService
from backend.app.services.live_security.orchestrator import LiveSecurityOrchestrator
from backend.app.services.live_security.schemas import (
    LiveCheckOptions,
    LiveSecurityResultBundle,
)
from ml.data.url_normalization import NormalizedURL, normalize_url
from ml.features.feature_schema import FEATURE_SCHEMA_VERSION

_logger = logging.getLogger("webknit.scan")

_EXPLICIT_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$", re.DOTALL)
_SUPPORTED_SCHEMES = frozenset({"http", "https"})
_FORBIDDEN_SCHEMES = frozenset(
    {
        "javascript",
        "data",
        "file",
        "vbscript",
        "blob",
        "about",
        "mailto",
        "tel",
        "ftp",
        "ftps",
        "gopher",
        "ws",
        "wss",
        "ssh",
        "chrome",
        "view-source",
    }
)
_CTRL_OR_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")

_ALL_LIVE_CHECK_NAMES = (
    "dns",
    "rdap",
    "tls",
    "redirect_analysis",
    "live_page_inspection",
    "threat_intelligence",
)


def validate_submitted_url(raw_url: str | None, *, max_url_length: int) -> NormalizedURL:
    """Validate an incoming URL string strictly offline without modifying its semantics.

    Preserves deceptive userinfo (``@``) and query strings intact for downstream
    Block 3 feature extraction and Block 5 domain intelligence.
    """
    if raw_url is None or not isinstance(raw_url, str):
        raise WebKnitAPIError(
            ErrorCode.INVALID_URL,
            "URL must be a non-empty string.",
            status_code=400,
        )

    stripped = raw_url.strip()
    if not stripped:
        raise WebKnitAPIError(
            ErrorCode.INVALID_URL,
            "URL must not be empty or whitespace only.",
            status_code=400,
        )

    if len(stripped) > max_url_length:
        raise WebKnitAPIError(
            ErrorCode.URL_TOO_LONG,
            f"URL exceeds maximum permitted length of {max_url_length} characters.",
            status_code=400,
            details={"max_url_length": max_url_length, "received_length": len(stripped)},
        )

    if _CTRL_OR_WS_RE.search(stripped):
        raise WebKnitAPIError(
            ErrorCode.INVALID_URL,
            "URL contains invalid whitespace or control characters.",
            status_code=400,
        )

    if "://" in stripped:
        scheme_candidate = stripped.split("://", 1)[0].lower()
        if scheme_candidate not in _SUPPORTED_SCHEMES:
            raise WebKnitAPIError(
                ErrorCode.UNSUPPORTED_SCHEME,
                f"Unsupported URL scheme '{scheme_candidate}://'. Only HTTP and HTTPS URLs are supported.",
                status_code=400,
                details={"scheme": scheme_candidate, "supported_schemes": sorted(_SUPPORTED_SCHEMES)},
            )
    else:
        match = _EXPLICIT_SCHEME_RE.match(stripped)
        if match:
            prefix = match.group(1).lower()
            remainder = match.group(2)
            if prefix in _FORBIDDEN_SCHEMES or (
                "." not in prefix and not re.match(r"^\d{1,5}(?:[/?#]|$)", remainder)
            ):
                raise WebKnitAPIError(
                    ErrorCode.UNSUPPORTED_SCHEME,
                    f"Unsupported URL scheme '{prefix}:'. Only HTTP and HTTPS URLs are supported.",
                    status_code=400,
                    details={"scheme": prefix, "supported_schemes": sorted(_SUPPORTED_SCHEMES)},
                )

    parsed = normalize_url(stripped)
    if not parsed.is_valid_url or not parsed.hostname:
        raise WebKnitAPIError(
            ErrorCode.INVALID_URL,
            f"Submitted URL is malformed or lacks a valid destination hostname ({parsed.parse_error or 'invalid_host'}).",
            status_code=400,
            details={"parse_error": parsed.parse_error or "invalid_host"},
        )

    return parsed


class ScanService:
    """Stateless single and batch URL scan orchestrator (offline by default; opt-in Block 8 live checks)."""

    def __init__(
        self,
        *,
        settings: Settings,
        inference_service: InferenceService,
        domain_service: DomainService,
        explanation_engine: ExplanationEngineService | None = None,
        live_orchestrator: LiveSecurityOrchestrator | None = None,
    ) -> None:
        self._settings = settings
        self._inference_service = inference_service
        self._domain_service = domain_service
        self._explanation_engine = explanation_engine or ExplanationEngineService()
        self._live_orchestrator = live_orchestrator or LiveSecurityOrchestrator(settings=settings)

    def _execute_scan_pipeline(
        self,
        raw_url: str,
        *,
        scan_id: str | None = None,
        live_checks: LiveCheckOptions | None = None,
        third_party_url_sharing_consent: bool = False,
    ) -> tuple[URLScanResponse, ResearcherInspectionRecord]:
        """Run offline ML + Domain checks, optional Block 8 live checks, and risk_policy_v2 synthesis."""
        total_t0 = time.perf_counter()
        resolved_scan_id = scan_id or str(uuid.uuid4())
        checked_at_utc = datetime.now(UTC).isoformat()

        norm_t0 = time.perf_counter()
        parsed = validate_submitted_url(raw_url, max_url_length=self._settings.max_url_length)
        norm_ms = round((time.perf_counter() - norm_t0) * 1000.0, 3)

        # Independent offline execution: ML NEVER sees Domain outputs, and vice versa
        model_evidence = self._inference_service.predict_single(raw_url)
        domain_evidence = self._domain_service.analyze_for_scan(raw_url)

        # Opt-in Block 8 live checks: executed ONLY when explicitly requested
        opts = live_checks or LiveCheckOptions()
        live_bundle: LiveSecurityResultBundle | None = None
        extra_evidence: list[NormalizedEvidenceItem] = []
        if opts.any_requested():
            live_bundle, extra_evidence = self._live_orchestrator.run_requested_checks(
                raw_url,
                options=opts,
                third_party_url_sharing_consent=third_party_url_sharing_consent,
            )

        # Separate decision & natural-English explanation layer (risk_policy_v2)
        synthesis = self._explanation_engine.evaluate(
            scan_id=resolved_scan_id,
            submitted_url=raw_url,
            normalized_url=parsed.normalized_url,
            checked_at_utc=checked_at_utc,
            model_evidence=model_evidence,
            domain_evidence=domain_evidence,
            extra_evidence=extra_evidence,
        )

        checks_performed = ["offline_url_feature_analysis"]
        if model_evidence.status == ComponentStatus.SUCCESS:
            checks_performed.append("offline_machine_learning_inference")
        if domain_evidence.status == ComponentStatus.SUCCESS:
            checks_performed.append("offline_domain_intelligence")

        executed_live: set[str] = set()
        if live_bundle is not None:
            for check_name in live_bundle.executed_checks:
                executed_live.add(check_name)
                checks_performed.append(f"live_{check_name}")
        checks_performed.append("offline_evidence_synthesis_and_explanation")

        checks_not_performed = [
            name for name in _ALL_LIVE_CHECK_NAMES if name not in executed_live
        ]
        is_offline_only = len(executed_live) == 0

        # Aggregate orchestration status honestly without hiding partial failures
        ml_ok = model_evidence.status == ComponentStatus.SUCCESS
        dom_ok = domain_evidence.status == ComponentStatus.SUCCESS
        if ml_ok and dom_ok:
            overall_status = ScanExecutionStatus.SUCCESS
        elif ml_ok or dom_ok:
            overall_status = ScanExecutionStatus.PARTIAL_SUCCESS
        elif (
            model_evidence.status == ComponentStatus.UNAVAILABLE
            and domain_evidence.status == ComponentStatus.UNAVAILABLE
        ):
            overall_status = ScanExecutionStatus.UNAVAILABLE
        elif domain_evidence.status == ComponentStatus.INVALID_INPUT:
            overall_status = ScanExecutionStatus.INVALID_INPUT
        else:
            overall_status = ScanExecutionStatus.ERROR

        total_ms = round((time.perf_counter() - total_t0) * 1000.0, 3)

        # Privacy-safe log: NEVER log raw URL, query parameters, or API keys
        _logger.info(
            "url_scan scan_id=%s status=%s verdict=%s rule=%s ml_status=%s domain_status=%s live_checks=%d host=%s total_ms=%.2f",
            resolved_scan_id,
            overall_status,
            synthesis.final_assessment.verdict,
            synthesis.final_assessment.applied_rule_id,
            model_evidence.status,
            domain_evidence.status,
            len(executed_live),
            sanitize_hostname_for_log(raw_url),
            total_ms,
        )

        dom_meta = domain_evidence.metadata
        response = URLScanResponse(
            scan_id=resolved_scan_id,
            status=overall_status,
            submitted_url=raw_url,
            normalized_url=parsed.normalized_url,
            checked_at_utc=checked_at_utc,
            model_evidence=model_evidence,
            domain_evidence=domain_evidence,
            live_security=live_bundle,
            future_security_checks=synthesis.future_security_checks,
            final_assessment=synthesis.final_assessment,
            explanation=synthesis.explanation,
            supporting_evidence=synthesis.supporting_evidence,
            reassuring_evidence=synthesis.reassuring_evidence,
            contextual_evidence=synthesis.contextual_evidence,
            recommended_action=synthesis.recommended_action,
            timings=ScanTimings(
                total_ms=total_ms,
                normalization_ms=norm_ms,
                ml_inference_ms=model_evidence.latency_ms,
                domain_intelligence_ms=domain_evidence.latency_ms,
                live_security_total_ms=(
                    live_bundle.total_live_checks_ms if live_bundle is not None else None
                ),
                evidence_normalization_ms=synthesis.timings.evidence_normalization_ms,
                decision_policy_ms=synthesis.timings.decision_policy_ms,
                explanation_generation_ms=synthesis.timings.explanation_generation_ms,
                synthesis_total_ms=synthesis.timings.total_synthesis_ms,
            ),
            checks_performed=checks_performed,
            checks_not_performed=checks_not_performed,
            metadata=ScanMetadata(
                model_version=model_evidence.model_version or self._inference_service.model_version,
                registry_version=(
                    dom_meta.registry_version
                    if dom_meta is not None
                    else self._domain_service.registry_version
                ),
                shared_hosting_registry_version=(
                    dom_meta.shared_hosting_registry_version
                    if dom_meta is not None
                    else self._domain_service.shared_hosting_version
                ),
                analyzer_version=dom_meta.analyzer_version if dom_meta is not None else None,
                feature_schema_version=FEATURE_SCHEMA_VERSION,
                policy_version=self._explanation_engine.policy_version,
                explanation_generator_version=self._explanation_engine.explanation_version,
                score_semantics=SCORE_SEMANTICS_UNCALIBRATED,
                offline_analysis=is_offline_only,
                contains_final_verdict=True,
                external_providers_contacted=(
                    list(live_bundle.external_providers_contacted) if live_bundle is not None else []
                ),
            ),
        )
        return (response, synthesis.researcher_record)

    def scan_url(
        self,
        raw_url: str,
        *,
        scan_id: str | None = None,
        live_checks: LiveCheckOptions | None = None,
        third_party_url_sharing_consent: bool = False,
    ) -> URLScanResponse:
        """Validate and analyze one URL (strictly offline unless ``live_checks`` opt-in is passed)."""
        response, _ = self._execute_scan_pipeline(
            raw_url,
            scan_id=scan_id,
            live_checks=live_checks,
            third_party_url_sharing_consent=third_party_url_sharing_consent,
        )
        return response

    def inspect_scan_for_researcher(
        self,
        raw_url: str,
        *,
        scan_id: str | None = None,
        live_checks: LiveCheckOptions | None = None,
        third_party_url_sharing_consent: bool = False,
    ) -> ResearcherInspectionRecord:
        """Read-only Researcher View interface returning full evidence ledger and explanation trace.

        Never persists the submitted URL or result on the server.
        """
        resolved_scan_id = scan_id or str(uuid.uuid4())
        try:
            _, record = self._execute_scan_pipeline(
                raw_url,
                scan_id=resolved_scan_id,
                live_checks=live_checks,
                third_party_url_sharing_consent=third_party_url_sharing_consent,
            )
            return record
        except WebKnitAPIError as exc:
            synthesis = self._explanation_engine.evaluate(
                scan_id=resolved_scan_id,
                submitted_url=raw_url,
                normalized_url=None,
                checked_at_utc=datetime.now(UTC).isoformat(),
                model_evidence=None,
                domain_evidence=None,
                invalid_input_reason=exc.message,
            )
            return synthesis.researcher_record

    def scan_batch(
        self,
        urls: list[str],
        *,
        live_checks: LiveCheckOptions | None = None,
        third_party_url_sharing_consent: bool = False,
    ) -> BatchURLScanResponse:
        """Scan a bounded batch of URLs preserving exact order, isolation, and independent verdicts.

        Enforces stricter ``live_max_batch_size`` (default 5) when any live check is requested,
        while preserving ``max_batch_size`` (default 20) for offline batches.
        """
        opts = live_checks or LiveCheckOptions()
        live_requested = opts.any_requested()
        if live_requested and self._settings.env == "production":
            raise WebKnitAPIError(
                ErrorCode.INVALID_REQUEST,
                "Batch scans are offline. Use Advanced Scan for a single address.",
                status_code=400,
            )
        max_batch = (
            min(self._settings.max_batch_size, self._settings.live_max_batch_size)
            if live_requested
            else self._settings.max_batch_size
        )
        if len(urls) > max_batch:
            mode_label = "live-enabled" if live_requested else "offline"
            raise WebKnitAPIError(
                ErrorCode.RESOURCE_LIMIT_EXCEEDED,
                f"Batch contains {len(urls)} URLs, exceeding maximum {mode_label} batch size of {max_batch}.",
                status_code=400,
                details={
                    "max_batch_size": max_batch,
                    "submitted_count": len(urls),
                    "live_checks_requested": live_requested,
                },
            )

        batch_t0 = time.perf_counter()
        batch_id = str(uuid.uuid4())
        checked_at_utc = datetime.now(UTC).isoformat()

        items: list[BatchScanItemResult] = []
        succeeded = 0
        partial = 0
        failed = 0
        any_live_executed = False

        for idx, raw_url in enumerate(urls):
            item_scan_id = str(uuid.uuid4())
            try:
                scan_res = self.scan_url(
                    raw_url,
                    scan_id=item_scan_id,
                    live_checks=opts,
                    third_party_url_sharing_consent=third_party_url_sharing_consent,
                )
                if not scan_res.metadata.offline_analysis:
                    any_live_executed = True
                if scan_res.status == ScanExecutionStatus.SUCCESS:
                    succeeded += 1
                elif scan_res.status == ScanExecutionStatus.PARTIAL_SUCCESS:
                    partial += 1
                else:
                    failed += 1
                items.append(
                    BatchScanItemResult(
                        index=idx,
                        scan_id=item_scan_id,
                        submitted_url=raw_url,
                        status=scan_res.status,
                        final_assessment=scan_res.final_assessment,
                        explanation=scan_res.explanation,
                        recommended_action=scan_res.recommended_action,
                        result=scan_res,
                    )
                )
            except WebKnitAPIError as exc:
                failed += 1
                invalid_syn = self._explanation_engine.evaluate(
                    scan_id=item_scan_id,
                    submitted_url=raw_url,
                    normalized_url=None,
                    checked_at_utc=datetime.now(UTC).isoformat(),
                    model_evidence=None,
                    domain_evidence=None,
                    invalid_input_reason=exc.message,
                )
                items.append(
                    BatchScanItemResult(
                        index=idx,
                        scan_id=item_scan_id,
                        submitted_url=raw_url,
                        status=ScanExecutionStatus.INVALID_INPUT,
                        error_code=str(exc.error_code),
                        error_message=exc.message,
                        final_assessment=invalid_syn.final_assessment,
                        explanation=invalid_syn.explanation,
                        recommended_action=invalid_syn.recommended_action,
                        result=None,
                    )
                )
            except Exception as exc:
                failed += 1
                _logger.exception(
                    "batch_item_unexpected_error batch_id=%s index=%d exc=%s",
                    batch_id,
                    idx,
                    type(exc).__name__,
                )
                items.append(
                    BatchScanItemResult(
                        index=idx,
                        scan_id=item_scan_id,
                        submitted_url=raw_url,
                        status=ScanExecutionStatus.ERROR,
                        error_code=str(ErrorCode.INTERNAL_SERVER_ERROR),
                        error_message="Unexpected error scanning this URL item.",
                        result=None,
                    )
                )

        total_ms = round((time.perf_counter() - batch_t0) * 1000.0, 2)
        _logger.info(
            "batch_scan batch_id=%s total=%d succeeded=%d partial=%d failed=%d live=%s total_ms=%.2f",
            batch_id,
            len(urls),
            succeeded,
            partial,
            failed,
            live_requested,
            total_ms,
        )

        return BatchURLScanResponse(
            batch_id=batch_id,
            checked_at_utc=checked_at_utc,
            total_submitted=len(urls),
            succeeded_count=succeeded,
            partial_count=partial,
            failed_count=failed,
            aggregate_processing_ms=total_ms,
            max_batch_size=max_batch,
            policy_version=self._explanation_engine.policy_version,
            history_retained=False,
            offline_analysis=not any_live_executed,
            contains_final_verdict=True,
            items=items,
        )
