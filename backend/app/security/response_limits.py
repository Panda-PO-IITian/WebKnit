"""Bounded HTTP response streaming and incremental decompression-bomb protection.

Guarantees:
    * Rejects responses whose declared ``Content-Length`` exceeds ``max_wire_bytes``.
    * Enforces actual streamed wire bytes <= ``max_wire_bytes`` (default 512 KiB)
      even when ``Content-Length`` is missing, forged, or chunked.
    * Enforces actual incremental decompressed bytes <= ``max_decompressed_bytes``
      (default 1 MiB) using ``zlib.decompressobj().decompress(chunk, max_length=...)``
      so gzip/deflate compression bombs are aborted immediately without memory exhaustion.
    * Enforces maximum header size and header count limits.
"""

from __future__ import annotations

import zlib
from collections.abc import Iterable
from dataclasses import dataclass

DEFAULT_MAX_WIRE_BYTES = 512 * 1024  # 512 KiB
DEFAULT_MAX_DECOMPRESSED_BYTES = 1024 * 1024  # 1 MiB
DEFAULT_MAX_HEADER_BYTES = 32 * 1024  # 32 KiB
DEFAULT_MAX_HEADER_COUNT = 100


class ResponseLimitExceededError(Exception):
    """Raised when an HTTP response exceeds WebKnit's byte, decompression, or header limits."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message


@dataclass(frozen=True)
class BoundedReadResult:
    """Bounded response payload metadata (body discarded by callers immediately after parsing)."""

    content: bytes
    wire_bytes_read: int
    decompressed_bytes: int
    content_encoding: str


def validate_response_headers(
    headers: list[tuple[bytes, bytes]],
    *,
    max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES,
    max_header_count: int = DEFAULT_MAX_HEADER_COUNT,
    max_wire_bytes: int = DEFAULT_MAX_WIRE_BYTES,
) -> dict[str, str]:
    """Validate response header count, total header byte size, and declared Content-Length."""
    if len(headers) > max_header_count:
        raise ResponseLimitExceededError(
            "TOO_MANY_RESPONSE_HEADERS",
            f"Response header count ({len(headers)}) exceeds limit ({max_header_count}).",
        )

    total_bytes = 0
    header_map: dict[str, str] = {}
    for raw_name, raw_val in headers:
        total_bytes += len(raw_name) + len(raw_val) + 4
        if total_bytes > max_header_bytes:
            raise ResponseLimitExceededError(
                "RESPONSE_HEADERS_TOO_LARGE",
                f"Response headers exceed maximum size of {max_header_bytes} bytes.",
            )
        name = raw_name.decode("latin-1", errors="replace").strip().lower()
        val = raw_val.decode("latin-1", errors="replace").strip()
        if name in header_map:
            header_map[name] = f"{header_map[name]}, {val}"
        else:
            header_map[name] = val

    cl = header_map.get("content-length")
    if cl is not None:
        first_cl = cl.split(",", 1)[0].strip()
        try:
            declared = int(first_cl)
        except ValueError as exc:
            raise ResponseLimitExceededError(
                "MALFORMED_CONTENT_LENGTH",
                "Response supplied a non-numeric Content-Length header.",
            ) from exc
        if declared < 0:
            raise ResponseLimitExceededError(
                "MALFORMED_CONTENT_LENGTH",
                "Response supplied a negative Content-Length header.",
            )
        if declared > max_wire_bytes:
            raise ResponseLimitExceededError(
                "RESPONSE_BODY_TOO_LARGE",
                f"Declared Content-Length ({declared} bytes) exceeds limit ({max_wire_bytes} bytes).",
            )

    return header_map


def read_bounded_stream(
    chunks: Iterable[bytes],
    *,
    content_encoding: str = "",
    max_wire_bytes: int = DEFAULT_MAX_WIRE_BYTES,
    max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> BoundedReadResult:
    """Consume raw HTTP wire chunks while enforcing strict compressed & decompressed byte caps."""
    encoding = content_encoding.strip().lower()
    decompressor: zlib._Decompress | None = None
    if encoding in {"gzip", "x-gzip"}:
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif encoding == "deflate":
        # Auto-detect zlib wrapper vs raw deflate stream safely
        decompressor = zlib.decompressobj(zlib.MAX_WBITS | 32)
    elif encoding in {"", "identity"}:
        decompressor = None
    else:
        raise ResponseLimitExceededError(
            "UNSUPPORTED_CONTENT_ENCODING",
            f"Unsupported Content-Encoding '{encoding}' rejected for safe bounded inspection.",
        )

    wire_total = 0
    decomp_total = 0
    output_parts: list[bytes] = []

    for chunk in chunks:
        if not chunk:
            continue
        wire_total += len(chunk)
        if wire_total > max_wire_bytes:
            raise ResponseLimitExceededError(
                "RESPONSE_BODY_TOO_LARGE",
                f"Streamed response exceeded wire limit of {max_wire_bytes} bytes.",
            )

        if decompressor is None:
            decomp_total += len(chunk)
            if decomp_total > max_decompressed_bytes:
                raise ResponseLimitExceededError(
                    "DECOMPRESSED_BODY_TOO_LARGE",
                    f"Response exceeded maximum content limit of {max_decompressed_bytes} bytes.",
                )
            output_parts.append(chunk)
        else:
            remaining = max_decompressed_bytes - decomp_total
            try:
                # Request at most remaining + 1 bytes so a gzip bomb cannot allocate gigabytes!
                part = decompressor.decompress(chunk, remaining + 1)
            except zlib.error as exc:
                raise ResponseLimitExceededError(
                    "MALFORMED_COMPRESSED_STREAM",
                    f"Compressed HTTP stream could not be safely decoded ({type(exc).__name__}).",
                ) from exc
            decomp_total += len(part)
            if decomp_total > max_decompressed_bytes or decompressor.unconsumed_tail:
                raise ResponseLimitExceededError(
                    "DECOMPRESSED_BODY_TOO_LARGE",
                    f"Decompressed response exceeded limit of {max_decompressed_bytes} bytes (possible compression bomb).",
                )
            output_parts.append(part)

    if decompressor is not None:
        remaining = max_decompressed_bytes - decomp_total
        try:
            tail = decompressor.flush(max(1, remaining + 1))
        except zlib.error as exc:
            raise ResponseLimitExceededError(
                "MALFORMED_COMPRESSED_STREAM",
                "Compressed stream failed final integrity flush.",
            ) from exc
        decomp_total += len(tail)
        if decomp_total > max_decompressed_bytes:
            raise ResponseLimitExceededError(
                "DECOMPRESSED_BODY_TOO_LARGE",
                f"Decompressed response exceeded limit of {max_decompressed_bytes} bytes.",
            )
        if tail:
            output_parts.append(tail)

    return BoundedReadResult(
        content=b"".join(output_parts),
        wire_bytes_read=wire_total,
        decompressed_bytes=decomp_total,
        content_encoding=encoding or "identity",
    )
