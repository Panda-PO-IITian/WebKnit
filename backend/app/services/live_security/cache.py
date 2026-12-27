"""Thread-safe, TTL-bounded in-memory cache for Block 8 live security telemetry.

Privacy & Freshness Rules:
    * NEVER stores complete HTML response bodies.
    * NEVER stores raw sensitive URLs containing query tokens/credentials.
    * Enforces strict per-entry TTL expiration (respecting DNS TTLs and external
      threat-intelligence provider expiry timestamps).
    * Evicts oldest entries when ``max_entries`` is reached so memory remains
      strictly bounded on low-RAM laptops.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict
from typing import Any


def hash_cache_key(namespace: str, value: str) -> str:
    """Create a fixed-size privacy-safe cache key without retaining raw URL strings."""
    digest = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()
    return f"{namespace}:{digest}"


class BoundedTTLCache:
    """Thread-safe LRU + TTL in-memory cache with strict entry-count and expiry bounds."""

    def __init__(self, *, max_entries: int = 512) -> None:
        self._max_entries = max(16, max_entries)
        self._store: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._lock = threading.Lock()
        self._hits = 0
        self._misses = 0

    @property
    def hits(self) -> int:
        with self._lock:
            return self._hits

    @property
    def misses(self) -> int:
        with self._lock:
            return self._misses

    def get(self, key: str) -> Any | None:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self._misses += 1
                return None
            expires_at, value = entry
            if now >= expires_at:
                self._store.pop(key, None)
                self._misses += 1
                return None
            self._store.move_to_end(key)
            self._hits += 1
            return value

    def set(self, key: str, value: Any, *, ttl_seconds: float) -> None:
        if ttl_seconds <= 0:
            return
        expires_at = time.monotonic() + ttl_seconds
        with self._lock:
            self._store[key] = (expires_at, value)
            self._store.move_to_end(key)
            while len(self._store) > self._max_entries:
                self._store.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()
            self._hits = 0
            self._misses = 0

    def size(self) -> int:
        with self._lock:
            return len(self._store)
