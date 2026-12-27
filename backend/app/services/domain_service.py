"""Backend service adapter over Block 5's offline ``DomainIntelligenceService``.

Preserves Block 5's matching logic and schemas unmodified while adding lifecycle
readiness tracking, paginated public brand queries (active verified brands only),
and clean failure isolation for ``ScanService`` and ``/api/v1/domain/analyze``.
"""

from __future__ import annotations

import logging
import math
import time
import uuid
from datetime import UTC, datetime

from backend.app.core.config import Settings
from backend.app.core.exceptions import ErrorCode, WebKnitAPIError
from backend.app.schemas.brands import (
    BrandDetailResponse,
    BrandListResponse,
    BrandSummaryItem,
    PublicOfficialDomainItem,
)
from backend.app.schemas.common import ComponentStatus
from backend.app.schemas.domain import DomainAnalyzeResponse
from backend.app.schemas.scan import DomainEvidenceBlock
from backend.app.services.domain_intelligence import (
    AnalysisStatus,
    DomainIntelligenceService,
    load_brand_registry,
    load_shared_hosting_registry,
)
from backend.app.services.domain_intelligence.schemas import OfficialDomainRecord

_logger = logging.getLogger("webknit.domain")

_DOMAIN_CHECKS_PERFORMED = [
    "offline_url_hostname_parsing",
    "offline_official_domain_verification",
    "offline_brand_impersonation_and_lookalike_analysis",
    "offline_idn_punycode_and_uts39_confusable_analysis",
    "offline_shared_hosting_classification",
    "offline_brand_mention_analysis",
]

_DOMAIN_CHECKS_NOT_PERFORMED = [
    "machine_learning_inference",
    "dns",
    "rdap",
    "tls",
    "redirect_analysis",
    "live_page_inspection",
    "threat_intelligence",
]


class DomainService:
    """Lifecycle-managed adapter wrapping Block 5 ``DomainIntelligenceService``."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._engine: DomainIntelligenceService | None = None
        self._brand_registry_ready: bool = False
        self._shared_hosting_ready: bool = False
        self._brand_error: str | None = "Domain service not initialized."
        self._hosting_error: str | None = "Shared-hosting registry not initialized."
        self._load_ms: float = 0.0

    @property
    def is_ready(self) -> bool:
        return (
            self._engine is not None
            and self._brand_registry_ready
            and self._shared_hosting_ready
        )

    @property
    def brand_registry_ready(self) -> bool:
        return self._brand_registry_ready

    @property
    def shared_hosting_ready(self) -> bool:
        return self._shared_hosting_ready

    @property
    def brand_error(self) -> str | None:
        return self._brand_error

    @property
    def hosting_error(self) -> str | None:
        return self._hosting_error

    @property
    def load_ms(self) -> float:
        return self._load_ms

    @property
    def registry_version(self) -> str | None:
        return self._engine.brand_registry.registry_version if self._engine else None

    @property
    def shared_hosting_version(self) -> str | None:
        return self._engine.hosting_registry.registry_version if self._engine else None

    @property
    def verified_brand_count(self) -> int:
        return len(self._engine.brand_registry.organizations_by_id) if self._engine else 0

    @property
    def verified_domain_count(self) -> int:
        return len(self._engine.brand_registry.exact_hostname_map) if self._engine else 0

    @property
    def shared_hosting_provider_count(self) -> int:
        return len(self._engine.hosting_registry.providers_by_id) if self._engine else 0

    def initialize(self) -> bool:
        """Validate both registries and construct the cached offline domain engine once."""
        t0 = time.perf_counter()
        self._engine = None
        self._brand_registry_ready = False
        self._shared_hosting_ready = False
        self._brand_error = None
        self._hosting_error = None

        brand_path = self._settings.resolved_verified_brands_path
        hosting_path = self._settings.resolved_shared_hosting_path

        try:
            load_brand_registry(brand_path)
            self._brand_registry_ready = True
        except Exception as exc:
            self._brand_error = "Verified brand registry failed validation or is missing."
            _logger.error("brand_registry_init_failed exc=%s", type(exc).__name__)

        try:
            load_shared_hosting_registry(hosting_path)
            self._shared_hosting_ready = True
        except Exception as exc:
            self._hosting_error = "Shared-hosting registry failed validation or is missing."
            _logger.error("shared_hosting_init_failed exc=%s", type(exc).__name__)

        if self._brand_registry_ready and self._shared_hosting_ready:
            try:
                self._engine = DomainIntelligenceService(
                    brand_registry_path=brand_path,
                    shared_hosting_path=hosting_path,
                )
            except Exception as exc:
                self._brand_registry_ready = False
                self._brand_error = "Domain intelligence engine failed to initialize."
                _logger.exception("domain_engine_init_failed exc=%s", type(exc).__name__)

        self._load_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        _logger.info(
            "domain_service_init ready=%s brand_ready=%s hosting_ready=%s load_ms=%.2f",
            self.is_ready,
            self._brand_registry_ready,
            self._shared_hosting_ready,
            self._load_ms,
        )
        return self.is_ready

    def analyze_for_scan(self, raw_url: str) -> DomainEvidenceBlock:
        """Run Block 5 offline domain intelligence and package for ``URLScanResponse``."""
        if not self.is_ready or self._engine is None:
            return DomainEvidenceBlock(
                status=ComponentStatus.UNAVAILABLE,
                error_code=str(ErrorCode.DOMAIN_ANALYSIS_ERROR),
                error_message="Domain intelligence registries are currently unavailable.",
            )

        t0 = time.perf_counter()
        try:
            res = self._engine.analyze(raw_url)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            comp_status = (
                ComponentStatus.INVALID_INPUT
                if res.analysis_status == AnalysisStatus.INVALID_INPUT
                else ComponentStatus.SUCCESS
            )
            return DomainEvidenceBlock(
                status=comp_status,
                analysis_status=res.analysis_status,
                primary_evidence_category=res.primary_evidence_category,
                domain_analysis=res.domain_analysis,
                official_domain=res.official_domain,
                brand_analysis=res.brand_analysis,
                idn_analysis=res.idn_analysis,
                hosting_analysis=res.hosting_analysis,
                evidence=res.evidence,
                metadata=res.metadata,
                latency_ms=latency_ms,
            )
        except Exception as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            _logger.exception("domain_analysis_runtime_error exc=%s", type(exc).__name__)
            return DomainEvidenceBlock(
                status=ComponentStatus.ERROR,
                latency_ms=latency_ms,
                error_code=str(ErrorCode.DOMAIN_ANALYSIS_ERROR),
                error_message="Domain intelligence analysis failed unexpectedly.",
            )

    def analyze_standalone(self, raw_url: str) -> DomainAnalyzeResponse:
        """Execute standalone domain-only analysis for ``POST /api/v1/domain/analyze``."""
        if not self.is_ready or self._engine is None:
            raise WebKnitAPIError(
                ErrorCode.DOMAIN_ANALYSIS_ERROR,
                "Domain intelligence service is currently unavailable.",
                status_code=503,
            )

        t0 = time.perf_counter()
        try:
            res = self._engine.analyze(raw_url)
        except Exception as exc:
            _logger.exception("domain_standalone_error exc=%s", type(exc).__name__)
            raise WebKnitAPIError(
                ErrorCode.DOMAIN_ANALYSIS_ERROR,
                "Domain intelligence analysis failed unexpectedly.",
                status_code=500,
            ) from exc

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return DomainAnalyzeResponse(
            analysis_id=str(uuid.uuid4()),
            checked_at_utc=datetime.now(UTC).isoformat(),
            latency_ms=latency_ms,
            offline_analysis=True,
            contains_final_verdict=False,
            checks_performed=list(_DOMAIN_CHECKS_PERFORMED),
            checks_not_performed=list(_DOMAIN_CHECKS_NOT_PERFORMED),
            result=res,
        )

    @staticmethod
    def _to_public_domain(rec: OfficialDomainRecord) -> PublicOfficialDomainItem:
        return PublicOfficialDomainItem(
            hostname=rec.hostname,
            official_url=rec.official_url,
            domain_role=rec.domain_role,
            region_scope=rec.region_scope,
            match_policy=str(rec.match_policy),
            source_url=rec.source_url,
            source_title=rec.source_title,
            verified_at=rec.verified_at.isoformat(),
            last_reviewed_at=rec.last_reviewed_at.isoformat(),
            ownership_scope=rec.ownership_scope,
        )

    def list_verified_brands(
        self,
        *,
        search: str | None = None,
        category: str | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> BrandListResponse:
        """Return paginated active verified organisations (never pending review candidates)."""
        if not self.is_ready or self._engine is None:
            raise WebKnitAPIError(
                ErrorCode.DOMAIN_ANALYSIS_ERROR,
                "Verified brand registry is currently unavailable.",
                status_code=503,
            )

        doc = self._engine.brand_registry.document
        orgs = list(doc.organizations)
        categories_available = sorted({o.category for o in orgs})

        filtered = orgs
        if category:
            cat_norm = category.strip().lower()
            filtered = [o for o in filtered if o.category.lower() == cat_norm]
        if search:
            needle = search.strip().lower()
            filtered = [
                o
                for o in filtered
                if needle in o.display_name.lower()
                or needle in o.brand_id.lower()
                or needle in o.legal_entity.lower()
                or any(needle in a for a in o.aliases)
                or any(needle in d.hostname for d in o.official_domains)
            ]

        filtered.sort(key=lambda o: (o.display_name.lower(), o.brand_id))
        total_filtered = len(filtered)
        total_pages = max(1, math.ceil(total_filtered / page_size)) if total_filtered > 0 else 0
        start_idx = (page - 1) * page_size
        page_slice = filtered[start_idx : start_idx + page_size]

        items = [
            BrandSummaryItem(
                brand_id=o.brand_id,
                display_name=o.display_name,
                legal_entity=o.legal_entity,
                category=o.category,
                region=o.region,
                primary_domain=o.official_domains[0].hostname,
                official_domain_count=len(o.official_domains),
                hosts_user_generated_content=o.hosts_user_generated_content,
                verified_domain_does_not_imply_page_safety=True,
            )
            for o in page_slice
        ]

        return BrandListResponse(
            registry_version=doc.registry_version,
            last_updated=doc.last_updated.isoformat(),
            total_verified_organizations=len(orgs),
            filtered_count=total_filtered,
            page=page,
            page_size=page_size,
            total_pages=total_pages,
            categories_available=categories_available,
            items=items,
        )

    def get_brand_detail(self, brand_id: str) -> BrandDetailResponse:
        """Return verified official and product domains for a single active brand."""
        if not self.is_ready or self._engine is None:
            raise WebKnitAPIError(
                ErrorCode.DOMAIN_ANALYSIS_ERROR,
                "Verified brand registry is currently unavailable.",
                status_code=503,
            )

        clean_id = brand_id.strip().lower()
        org = self._engine.brand_registry.organizations_by_id.get(clean_id)
        if org is None:
            raise WebKnitAPIError(
                ErrorCode.NOT_FOUND,
                f"Verified brand '{clean_id}' was not found in the active registry.",
                status_code=404,
            )

        all_public = [self._to_public_domain(d) for d in org.official_domains]
        product_domains = [d for d in all_public if d.domain_role == "product"]
        doc = self._engine.brand_registry.document

        return BrandDetailResponse(
            registry_version=doc.registry_version,
            last_updated=doc.last_updated.isoformat(),
            brand_id=org.brand_id,
            display_name=org.display_name,
            legal_entity=org.legal_entity,
            category=org.category,
            region=org.region,
            hosts_user_generated_content=org.hosts_user_generated_content,
            verified_domain_does_not_imply_page_safety=True,
            official_domains=all_public,
            product_domains=product_domains,
        )
