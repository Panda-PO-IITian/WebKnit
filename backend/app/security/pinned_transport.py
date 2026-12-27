"""IP-pinned TCP/TLS transport preventing DNS rebinding and environment proxy bypasses.

Security guarantees:
    * Connects raw TCP sockets strictly to the pre-validated numeric ``pinned_ip``
      using ``socket.socket(ip_family, socket.SOCK_STREAM)`` + ``sock.connect((ip, port))``
      — ZERO DNS lookups ever happen at connection time!
    * Preserves ``original_hostname`` for HTTP ``Host`` header, TLS SNI
      (``server_hostname``), and full ``ssl.CERT_REQUIRED`` + ``check_hostname=True``
      certificate verification using ``certifi`` root CAs.
    * Explicitly sets ``proxy=None`` on ``httpcore.ConnectionPool`` so system
      environment variables (``HTTP_PROXY``, ``HTTPS_PROXY``, ``ALL_PROXY``) can
      NEVER divert traffic around WebKnit's SSRF destination validator.
    * Records every connected ``(pinned_ip, port, original_hostname)`` tuple in
      ``connected_endpoints`` so security tests can verify exact wire endpoints.
"""

from __future__ import annotations

import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass

import certifi
import httpcore
from httpcore._backends.base import SOCKET_OPTION, NetworkBackend, NetworkStream
from httpcore._backends.sync import SyncStream

from backend.app.security.dns_safety import PinnedDestination, RestrictedDestinationError
from backend.app.security.ip_address_validator import validate_ip_address

# Injectable low-level TCP opener for deterministic transport tests:
# (ip_family, pinned_ip, port, timeout) -> socket.socket | NetworkStream
RawSocketConnectorFn = Callable[[int, str, int, float | None], socket.socket | NetworkStream]


@dataclass(frozen=True)
class ConnectedEndpointRecord:
    """Audit record proving the exact numeric IP and SNI hostname used for one TCP connection."""

    pinned_ip: str
    port: int
    original_hostname: str
    ip_family: int


def create_verified_ssl_context() -> ssl.SSLContext:
    """Create a strict TLS client context with certificate and hostname verification enabled."""
    ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH, cafile=certifi.where())
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _default_direct_ip_socket(
    ip_family: int,
    pinned_ip: str,
    port: int,
    timeout: float | None,
) -> socket.socket:
    """Open a raw TCP socket directly to a numeric IP literal (zero DNS resolution)."""
    sock = socket.socket(ip_family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        addr: tuple[object, ...] = (pinned_ip, port, 0, 0) if ip_family == socket.AF_INET6 else (pinned_ip, port)
        sock.connect(addr)  # type: ignore[arg-type]
        return sock
    except Exception:
        sock.close()
        raise


class PinnedNetworkBackend(NetworkBackend):
    """``httpcore.NetworkBackend`` strictly pinned to a single pre-validated public IP."""

    def __init__(
        self,
        pinned: PinnedDestination,
        *,
        socket_connector: RawSocketConnectorFn | None = None,
    ) -> None:
        self._pinned = pinned
        self._socket_connector = socket_connector or _default_direct_ip_socket
        self.connected_endpoints: list[ConnectedEndpointRecord] = []

    @property
    def pinned(self) -> PinnedDestination:
        return self._pinned

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: list[SOCKET_OPTION] | None = None,  # type: ignore[override]
    ) -> NetworkStream:
        """Connect strictly to ``self._pinned.pinned_ip`` without any DNS lookup."""
        _ = (local_address, socket_options)

        req_host = host.strip().lower().rstrip(".")
        if req_host.startswith("[") and req_host.endswith("]"):
            req_host = req_host[1:-1]

        expected_host = self._pinned.target.hostname.lower().rstrip(".")
        if req_host != expected_host or port != self._pinned.target.port:
            raise RestrictedDestinationError(
                "PINNED_ENDPOINT_MISMATCH",
                f"Blocked mismatched connection target ({req_host}:{port}) vs pinned ({expected_host}:{self._pinned.target.port}).",
            )

        # Defense-in-depth re-check of numeric pinned IP before touching a socket
        ip_recheck = validate_ip_address(self._pinned.pinned_ip)
        if not ip_recheck.is_allowed_public:
            raise RestrictedDestinationError(
                "RESTRICTED_IP_DESTINATION",
                f"Pinned IP rejected by defense-in-depth check ({ip_recheck.block_reason}).",
            )

        self.connected_endpoints.append(
            ConnectedEndpointRecord(
                pinned_ip=self._pinned.pinned_ip,
                port=self._pinned.target.port,
                original_hostname=expected_host,
                ip_family=self._pinned.ip_family,
            )
        )

        raw_or_stream = self._socket_connector(
            self._pinned.ip_family,
            self._pinned.pinned_ip,
            self._pinned.target.port,
            timeout,
        )
        if isinstance(raw_or_stream, NetworkStream):
            return raw_or_stream
        return SyncStream(raw_or_stream)

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: list[SOCKET_OPTION] | None = None,  # type: ignore[override]
    ) -> NetworkStream:
        _ = (path, timeout, socket_options)
        raise RestrictedDestinationError(
            "UNIX_SOCKET_BLOCKED",
            "Unix domain socket connections are strictly prohibited.",
        )

    def sleep(self, seconds: float) -> None:
        import time

        time.sleep(seconds)


def build_pinned_connection_pool(
    pinned: PinnedDestination,
    *,
    socket_connector: RawSocketConnectorFn | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[httpcore.ConnectionPool, PinnedNetworkBackend]:
    """Create a proxy-free, single-destination IP-pinned ``httpcore.ConnectionPool``."""
    backend = PinnedNetworkBackend(pinned, socket_connector=socket_connector)
    pool = httpcore.ConnectionPool(
        ssl_context=ssl_context or create_verified_ssl_context(),
        proxy=None,  # Strictly ignore system proxy environment variables!
        max_connections=1,
        max_keepalive_connections=0,
        http1=True,
        http2=False,
        retries=0,
        network_backend=backend,
    )
    return (pool, backend)
