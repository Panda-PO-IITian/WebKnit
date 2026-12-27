"""Unified SSRF-safe, IP-pinned, proxy-free, bounded HTTP client for WebKnit Block 8.

Combines:
    * ``destination_policy.validate_active_destination``
    * ``dns_safety.resolve_and_pin_destination`` (validates ALL A/AAAA records)
    * ``pinned_transport.build_pinned_connection_pool`` (zero connect-time DNS,
      proxy=None, SNI + CERT_REQUIRED preserved)
    * ``redirect_guard.evaluate_redirect_hop`` (manual hop-by-hop validation)
    * ``response_limits.validate_response_headers`` + ``read_bounded_stream``
      (512 KiB wire cap, 1 MiB incremental decompressed cap)

Never sends cookies, never sends Authorization headers to untrusted sites,
never follows redirects automatically, and never executes JavaScript or fetches
sub-resources.
"""

from __future__ import annotations

import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import httpcore

from backend.app.security.destination_policy import (
    DEFAULT_ALLOWED_PORTS,
    DestinationPolicyError,
    ValidatedURLTarget,
    validate_active_destination,
)
from backend.app.security.dns_safety import (
    AddressResolverFn,
    DNSResolutionError,
    PinnedDestination,
    RestrictedDestinationError,
    resolve_and_pin_destination,
)
from backend.app.security.pinned_transport import (
    ConnectedEndpointRecord,
    RawSocketConnectorFn,
    build_pinned_connection_pool,
)
from backend.app.security.redirect_guard import (
    DEFAULT_MAX_REDIRECTS,
    REDIRECT_STATUS_CODES,
    evaluate_redirect_hop,
)
from backend.app.security.response_limits import (
    DEFAULT_MAX_DECOMPRESSED_BYTES,
    DEFAULT_MAX_HEADER_BYTES,
    DEFAULT_MAX_WIRE_BYTES,
    ResponseLimitExceededError,
    read_bounded_stream,
    validate_response_headers,
)

WEBKNIT_USER_AGENT = "WebKnit-Security-Inspector/0.8 (+offline-ml-and-safe-inspection)"


@dataclass(frozen=True)
class SingleHopFetchResult:
    """Raw single-hop bounded HTTP response returned by ``SafeHTTPClient.fetch_single_hop``."""

    target: ValidatedURLTarget
    pinned: PinnedDestination
    status_code: int
    headers: dict[str, str]
    body: bytes
    wire_bytes_read: int = 0
    decompressed_bytes: int = 0
    latency_ms: float = 0.0
    connected_endpoints: tuple[ConnectedEndpointRecord, ...] = ()


@dataclass(frozen=True)
class RedirectHopRecord:
    """Sanitized telemetry for one executed or blocked hop in a redirect chain."""

    hop_index: int
    source_hostname: str
    source_scheme: str
    status_code: int | None
    destination_hostname: str | None
    destination_scheme: str | None
    pinned_ip: str | None
    crossed_registrable_domain: bool
    https_downgrade: bool
    blocked: bool
    block_reason: str | None = None
    latency_ms: float = 0.0


@dataclass(frozen=True)
class SafeFetchChainResult:
    """Complete result of following up to ``max_redirects`` manually validated hops."""

    ok: bool
    original_hostname: str
    final_target: ValidatedURLTarget | None
    final_status_code: int | None
    final_headers: dict[str, str]
    final_body: bytes
    wire_bytes_read: int
    decompressed_bytes: int
    hops: tuple[RedirectHopRecord, ...] = field(default_factory=tuple)
    redirect_count: int = 0
    crossed_registrable_domain: bool = False
    https_downgrade_detected: bool = False
    redirect_loop_detected: bool = False
    redirect_limit_exceeded: bool = False
    blocked_destination: bool = False
    error_code: str | None = None
    error_message: str | None = None
    total_latency_ms: float = 0.0
    connected_endpoints: tuple[ConnectedEndpointRecord, ...] = field(default_factory=tuple)


# Injectable single-hop executor for clean unit tests of redirects, HTML, RDAP, and providers:
# (pinned_destination, method, headers, body, read_body, timeout, max_wire, max_decomp) -> SingleHopFetchResult
HopExecutorFn = Callable[
    [PinnedDestination, str, dict[str, str], bytes | None, bool, float, int, int],
    SingleHopFetchResult,
]


class SafeHTTPClient:
    """SSRF-hardened, IP-pinned, manual-redirect, bounded HTTP client."""

    def __init__(
        self,
        *,
        dns_query_timeout: float = 2.0,
        dns_total_timeout: float = 4.0,
        request_timeout: float = 4.0,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        max_wire_bytes: int = DEFAULT_MAX_WIRE_BYTES,
        max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
        max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES,
        allowed_ports: frozenset[int] = DEFAULT_ALLOWED_PORTS,
        address_resolver: AddressResolverFn | None = None,
        socket_connector: RawSocketConnectorFn | None = None,
        ssl_context: ssl.SSLContext | None = None,
        hop_executor: HopExecutorFn | None = None,
    ) -> None:
        self._dns_query_timeout = dns_query_timeout
        self._dns_total_timeout = dns_total_timeout
        self._request_timeout = request_timeout
        self._max_redirects = max_redirects
        self._max_wire_bytes = max_wire_bytes
        self._max_decompressed_bytes = max_decompressed_bytes
        self._max_header_bytes = max_header_bytes
        self._allowed_ports = allowed_ports
        self._address_resolver = address_resolver
        self._socket_connector = socket_connector
        self._ssl_context = ssl_context
        self._hop_executor = hop_executor

    def _execute_real_pinned_hop(
        self,
        pinned: PinnedDestination,
        method: str,
        headers: dict[str, str],
        body: bytes | None,
        read_body: bool,
        timeout: float,
        max_wire_bytes: int,
        max_decompressed_bytes: int,
    ) -> SingleHopFetchResult:
        t0 = time.perf_counter()
        pool, backend = build_pinned_connection_pool(
            pinned,
            socket_connector=self._socket_connector,
            ssl_context=self._ssl_context,
        )
        req_headers: list[tuple[bytes, bytes]] = [
            (b"Host", pinned.target.hostname.encode("ascii")),
            (b"User-Agent", WEBKNIT_USER_AGENT.encode("ascii")),
            (b"Accept-Encoding", b"gzip, deflate"),
            (b"Connection", b"close"),
        ]
        for k, v in headers.items():
            lk = k.lower()
            if lk in {"host", "connection", "cookie", "proxy-authorization"}:
                continue
            req_headers.append((k.encode("latin-1"), v.encode("latin-1")))

        extensions = {
            "timeout": {
                "connect": timeout,
                "read": timeout,
                "write": timeout,
                "pool": timeout,
            },
            # Explicitly pin TLS SNI to the original validated hostname
            "sni_hostname": pinned.target.hostname.encode("ascii"),
        }

        try:
            with (
                pool,
                pool.stream(
                    method=method.upper(),
                    url=pinned.target.canonical_url,
                    headers=req_headers,
                    content=body,
                    extensions=extensions,
                ) as response,
            ):
                header_map = validate_response_headers(
                    response.headers,
                    max_header_bytes=self._max_header_bytes,
                    max_wire_bytes=max_wire_bytes,
                )
                if read_body and response.status not in REDIRECT_STATUS_CODES:
                    bounded = read_bounded_stream(
                        response.iter_stream(),
                        content_encoding=header_map.get("content-encoding", ""),
                        max_wire_bytes=max_wire_bytes,
                        max_decompressed_bytes=max_decompressed_bytes,
                    )
                    resp_bytes = bounded.content
                    wire_read = bounded.wire_bytes_read
                    decomp_read = bounded.decompressed_bytes
                else:
                    resp_bytes = b""
                    wire_read = 0
                    decomp_read = 0

                return SingleHopFetchResult(
                    target=pinned.target,
                    pinned=pinned,
                    status_code=int(response.status),
                    headers=header_map,
                    body=resp_bytes,
                    wire_bytes_read=wire_read,
                    decompressed_bytes=decomp_read,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    connected_endpoints=tuple(backend.connected_endpoints),
                )
        finally:
            pass

    def fetch_single_url(
        self,
        raw_url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        read_body: bool = True,
        require_https: bool = False,
        timeout: float | None = None,
        max_wire_bytes: int | None = None,
        max_decompressed_bytes: int | None = None,
    ) -> SingleHopFetchResult:
        """Validate, DNS-pin, and execute ONE single HTTP(S) request without following redirects."""
        target = validate_active_destination(
            raw_url,
            allowed_ports=self._allowed_ports,
            require_https=require_https,
        )
        pinned = resolve_and_pin_destination(
            target,
            query_timeout=self._dns_query_timeout,
            total_lifetime=self._dns_total_timeout,
            address_resolver=self._address_resolver,
        )
        executor = self._hop_executor or self._execute_real_pinned_hop
        return executor(
            pinned,
            method,
            headers or {},
            body,
            read_body,
            timeout if timeout is not None else self._request_timeout,
            max_wire_bytes if max_wire_bytes is not None else self._max_wire_bytes,
            max_decompressed_bytes
            if max_decompressed_bytes is not None
            else self._max_decompressed_bytes,
        )

    def fetch_with_manual_redirects(
        self,
        raw_url: str,
        *,
        read_final_body: bool = False,
        accept_header: str = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
        max_redirects: int | None = None,
        total_timeout: float | None = None,
    ) -> SafeFetchChainResult:
        """Manually follow up to ``max_redirects`` redirects, re-validating & re-pinning every hop."""
        t_start = time.perf_counter()
        hop_limit = self._max_redirects if max_redirects is None else max_redirects
        deadline = time.monotonic() + (
            total_timeout if total_timeout is not None else max(self._request_timeout * 2.5, 8.0)
        )

        try:
            current_target = validate_active_destination(
                raw_url,
                allowed_ports=self._allowed_ports,
            )
        except DestinationPolicyError as exc:
            return SafeFetchChainResult(
                ok=False,
                original_hostname="",
                final_target=None,
                final_status_code=None,
                final_headers={},
                final_body=b"",
                wire_bytes_read=0,
                decompressed_bytes=0,
                blocked_destination=exc.reason_code
                in {
                    "RESTRICTED_IP_DESTINATION",
                    "RESTRICTED_HOSTNAME",
                    "RESTRICTED_OR_AMBIGUOUS_IP",
                    "RESTRICTED_PORT",
                    "UNSUPPORTED_SCHEME",
                },
                error_code=exc.reason_code,
                error_message=exc.message,
                total_latency_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
            )

        orig_host = current_target.hostname
        visited: set[str] = {current_target.canonical_url}
        hops: list[RedirectHopRecord] = []
        endpoints: list[ConnectedEndpointRecord] = []
        crossed_domain = False
        downgraded = False

        executor = self._hop_executor or self._execute_real_pinned_hop

        for hop_idx in range(hop_limit + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0.05:
                return SafeFetchChainResult(
                    ok=False,
                    original_hostname=orig_host,
                    final_target=current_target,
                    final_status_code=None,
                    final_headers={},
                    final_body=b"",
                    wire_bytes_read=0,
                    decompressed_bytes=0,
                    hops=tuple(hops),
                    redirect_count=len(hops),
                    crossed_registrable_domain=crossed_domain,
                    https_downgrade_detected=downgraded,
                    error_code="TOTAL_TIMEOUT_EXCEEDED",
                    error_message="Redirect analysis exceeded total allowed time budget.",
                    total_latency_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                    connected_endpoints=tuple(endpoints),
                )

            try:
                pinned = resolve_and_pin_destination(
                    current_target,
                    query_timeout=min(self._dns_query_timeout, remaining),
                    total_lifetime=min(self._dns_total_timeout, remaining),
                    address_resolver=self._address_resolver,
                )
            except RestrictedDestinationError as exc:
                hops.append(
                    RedirectHopRecord(
                        hop_index=hop_idx,
                        source_hostname=current_target.hostname,
                        source_scheme=current_target.scheme,
                        status_code=None,
                        destination_hostname=current_target.hostname,
                        destination_scheme=current_target.scheme,
                        pinned_ip=None,
                        crossed_registrable_domain=crossed_domain,
                        https_downgrade=downgraded,
                        blocked=True,
                        block_reason=exc.reason_code,
                    )
                )
                return SafeFetchChainResult(
                    ok=False,
                    original_hostname=orig_host,
                    final_target=None,
                    final_status_code=None,
                    final_headers={},
                    final_body=b"",
                    wire_bytes_read=0,
                    decompressed_bytes=0,
                    hops=tuple(hops),
                    redirect_count=max(0, len(hops) - 1),
                    crossed_registrable_domain=crossed_domain,
                    https_downgrade_detected=downgraded,
                    blocked_destination=True,
                    error_code=exc.reason_code,
                    error_message=exc.message,
                    total_latency_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                    connected_endpoints=tuple(endpoints),
                )
            except DNSResolutionError as exc:
                return SafeFetchChainResult(
                    ok=False,
                    original_hostname=orig_host,
                    final_target=current_target,
                    final_status_code=None,
                    final_headers={},
                    final_body=b"",
                    wire_bytes_read=0,
                    decompressed_bytes=0,
                    hops=tuple(hops),
                    redirect_count=len(hops),
                    crossed_registrable_domain=crossed_domain,
                    https_downgrade_detected=downgraded,
                    error_code=exc.reason_code,
                    error_message=exc.message,
                    total_latency_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                    connected_endpoints=tuple(endpoints),
                )

            try:
                hop_res = executor(
                    pinned,
                    "GET",
                    {"Accept": accept_header},
                    None,
                    read_final_body,
                    min(self._request_timeout, remaining),
                    self._max_wire_bytes,
                    self._max_decompressed_bytes,
                )
            except ResponseLimitExceededError as exc:
                return SafeFetchChainResult(
                    ok=False,
                    original_hostname=orig_host,
                    final_target=current_target,
                    final_status_code=None,
                    final_headers={},
                    final_body=b"",
                    wire_bytes_read=0,
                    decompressed_bytes=0,
                    hops=tuple(hops),
                    redirect_count=len(hops),
                    crossed_registrable_domain=crossed_domain,
                    https_downgrade_detected=downgraded,
                    error_code=exc.reason_code,
                    error_message=exc.message,
                    total_latency_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                    connected_endpoints=tuple(endpoints),
                )
            except (httpcore.TimeoutException, TimeoutError):
                return SafeFetchChainResult(
                    ok=False,
                    original_hostname=orig_host,
                    final_target=current_target,
                    final_status_code=None,
                    final_headers={},
                    final_body=b"",
                    wire_bytes_read=0,
                    decompressed_bytes=0,
                    hops=tuple(hops),
                    redirect_count=len(hops),
                    crossed_registrable_domain=crossed_domain,
                    https_downgrade_detected=downgraded,
                    error_code="HTTP_TIMEOUT",
                    error_message=f"HTTP request to '{current_target.hostname}' timed out.",
                    total_latency_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                    connected_endpoints=tuple(endpoints),
                )
            except RestrictedDestinationError as exc:
                return SafeFetchChainResult(
                    ok=False,
                    original_hostname=orig_host,
                    final_target=None,
                    final_status_code=None,
                    final_headers={},
                    final_body=b"",
                    wire_bytes_read=0,
                    decompressed_bytes=0,
                    hops=tuple(hops),
                    redirect_count=len(hops),
                    crossed_registrable_domain=crossed_domain,
                    https_downgrade_detected=downgraded,
                    blocked_destination=True,
                    error_code=exc.reason_code,
                    error_message=exc.message,
                    total_latency_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                    connected_endpoints=tuple(endpoints),
                )
            except Exception as exc:
                return SafeFetchChainResult(
                    ok=False,
                    original_hostname=orig_host,
                    final_target=current_target,
                    final_status_code=None,
                    final_headers={},
                    final_body=b"",
                    wire_bytes_read=0,
                    decompressed_bytes=0,
                    hops=tuple(hops),
                    redirect_count=len(hops),
                    crossed_registrable_domain=crossed_domain,
                    https_downgrade_detected=downgraded,
                    error_code="HTTP_CONNECTION_ERROR",
                    error_message=f"HTTP connection failed ({type(exc).__name__}).",
                    total_latency_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                    connected_endpoints=tuple(endpoints),
                )

            endpoints.extend(hop_res.connected_endpoints)

            # Check if response is an HTTP redirect (301/302/303/307/308)
            if hop_res.status_code in REDIRECT_STATUS_CODES:
                if hop_idx >= hop_limit:
                    return SafeFetchChainResult(
                        ok=False,
                        original_hostname=orig_host,
                        final_target=current_target,
                        final_status_code=hop_res.status_code,
                        final_headers=hop_res.headers,
                        final_body=b"",
                        wire_bytes_read=hop_res.wire_bytes_read,
                        decompressed_bytes=hop_res.decompressed_bytes,
                        hops=tuple(hops),
                        redirect_count=len(hops),
                        crossed_registrable_domain=crossed_domain,
                        https_downgrade_detected=downgraded,
                        redirect_limit_exceeded=True,
                        error_code="REDIRECT_LIMIT_EXCEEDED",
                        error_message=f"Exceeded maximum allowed redirects ({hop_limit}).",
                        total_latency_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                        connected_endpoints=tuple(endpoints),
                    )

                eval_hop = evaluate_redirect_hop(
                    current_target=current_target,
                    location_header=hop_res.headers.get("location"),
                    visited_canonical_urls=visited,
                    allowed_ports=self._allowed_ports,
                )
                if eval_hop.is_cross_domain:
                    crossed_domain = True
                if eval_hop.is_https_downgrade:
                    downgraded = True

                hops.append(
                    RedirectHopRecord(
                        hop_index=hop_idx,
                        source_hostname=current_target.hostname,
                        source_scheme=current_target.scheme,
                        status_code=hop_res.status_code,
                        destination_hostname=(
                            eval_hop.next_target.hostname if eval_hop.next_target else None
                        ),
                        destination_scheme=(
                            eval_hop.next_target.scheme if eval_hop.next_target else None
                        ),
                        pinned_ip=pinned.pinned_ip,
                        crossed_registrable_domain=eval_hop.is_cross_domain,
                        https_downgrade=eval_hop.is_https_downgrade,
                        blocked=not eval_hop.allowed,
                        block_reason=eval_hop.block_reason_code,
                        latency_ms=hop_res.latency_ms,
                    )
                )

                if not eval_hop.allowed or eval_hop.next_target is None:
                    is_blocked = eval_hop.block_reason_code in {
                        "RESTRICTED_IP_DESTINATION",
                        "RESTRICTED_HOSTNAME",
                        "RESTRICTED_OR_AMBIGUOUS_IP",
                        "RESTRICTED_PORT",
                        "UNSUPPORTED_SCHEME",
                        "USERINFO_NOT_ALLOWED_IN_ACTIVE_FETCH",
                        "PARSER_DISAGREEMENT_REJECTED",
                    }
                    return SafeFetchChainResult(
                        ok=False,
                        original_hostname=orig_host,
                        final_target=current_target,
                        final_status_code=hop_res.status_code,
                        final_headers=hop_res.headers,
                        final_body=b"",
                        wire_bytes_read=hop_res.wire_bytes_read,
                        decompressed_bytes=hop_res.decompressed_bytes,
                        hops=tuple(hops),
                        redirect_count=len(hops),
                        crossed_registrable_domain=crossed_domain,
                        https_downgrade_detected=downgraded,
                        redirect_loop_detected=eval_hop.is_loop,
                        blocked_destination=is_blocked,
                        error_code=eval_hop.block_reason_code,
                        error_message=eval_hop.block_message,
                        total_latency_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                        connected_endpoints=tuple(endpoints),
                    )

                visited.add(eval_hop.next_target.canonical_url)
                current_target = eval_hop.next_target
                continue

            # Final non-redirect response reached safely
            return SafeFetchChainResult(
                ok=True,
                original_hostname=orig_host,
                final_target=current_target,
                final_status_code=hop_res.status_code,
                final_headers=hop_res.headers,
                final_body=hop_res.body,
                wire_bytes_read=hop_res.wire_bytes_read,
                decompressed_bytes=hop_res.decompressed_bytes,
                hops=tuple(hops),
                redirect_count=len(hops),
                crossed_registrable_domain=crossed_domain,
                https_downgrade_detected=downgraded,
                total_latency_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                connected_endpoints=tuple(endpoints),
            )

        return SafeFetchChainResult(
            ok=False,
            original_hostname=orig_host,
            final_target=current_target,
            final_status_code=None,
            final_headers={},
            final_body=b"",
            wire_bytes_read=0,
            decompressed_bytes=0,
            hops=tuple(hops),
            redirect_count=len(hops),
            crossed_registrable_domain=crossed_domain,
            https_downgrade_detected=downgraded,
            redirect_limit_exceeded=True,
            error_code="REDIRECT_LIMIT_EXCEEDED",
            error_message=f"Exceeded maximum allowed redirects ({hop_limit}).",
            total_latency_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
            connected_endpoints=tuple(endpoints),
        )
