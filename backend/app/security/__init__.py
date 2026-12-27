"""WebKnit Block 8 SSRF-prevention security boundary package."""

from backend.app.security.destination_policy import (
    ALLOWED_ACTIVE_SCHEMES,
    DEFAULT_ALLOWED_PORTS,
    DestinationPolicyError,
    ValidatedURLTarget,
    validate_active_destination,
)
from backend.app.security.dns_safety import (
    DNSResolutionError,
    PinnedDestination,
    RestrictedDestinationError,
    resolve_and_pin_destination,
)
from backend.app.security.ip_address_validator import (
    IPValidationResult,
    is_suspicious_nonstandard_ip_literal,
    validate_ip_address,
    validate_ip_set_all_public,
)
from backend.app.security.pinned_transport import (
    ConnectedEndpointRecord,
    PinnedNetworkBackend,
    build_pinned_connection_pool,
    create_verified_ssl_context,
)
from backend.app.security.redirect_guard import (
    DEFAULT_MAX_REDIRECTS,
    REDIRECT_STATUS_CODES,
    RedirectHopEvaluation,
    evaluate_redirect_hop,
)
from backend.app.security.response_limits import (
    DEFAULT_MAX_DECOMPRESSED_BYTES,
    DEFAULT_MAX_HEADER_BYTES,
    DEFAULT_MAX_WIRE_BYTES,
    BoundedReadResult,
    ResponseLimitExceededError,
    read_bounded_stream,
    validate_response_headers,
)
from backend.app.security.safe_http_client import (
    WEBKNIT_USER_AGENT,
    RedirectHopRecord,
    SafeFetchChainResult,
    SafeHTTPClient,
    SingleHopFetchResult,
)

__all__ = [
    "ALLOWED_ACTIVE_SCHEMES",
    "BoundedReadResult",
    "ConnectedEndpointRecord",
    "DEFAULT_ALLOWED_PORTS",
    "DEFAULT_MAX_DECOMPRESSED_BYTES",
    "DEFAULT_MAX_HEADER_BYTES",
    "DEFAULT_MAX_REDIRECTS",
    "DEFAULT_MAX_WIRE_BYTES",
    "DNSResolutionError",
    "DestinationPolicyError",
    "IPValidationResult",
    "PinnedDestination",
    "PinnedNetworkBackend",
    "REDIRECT_STATUS_CODES",
    "RedirectHopEvaluation",
    "RedirectHopRecord",
    "ResponseLimitExceededError",
    "RestrictedDestinationError",
    "SafeFetchChainResult",
    "SafeHTTPClient",
    "SingleHopFetchResult",
    "ValidatedURLTarget",
    "WEBKNIT_USER_AGENT",
    "build_pinned_connection_pool",
    "create_verified_ssl_context",
    "evaluate_redirect_hop",
    "is_suspicious_nonstandard_ip_literal",
    "read_bounded_stream",
    "resolve_and_pin_destination",
    "validate_active_destination",
    "validate_ip_address",
    "validate_ip_set_all_public",
    "validate_response_headers",
]
