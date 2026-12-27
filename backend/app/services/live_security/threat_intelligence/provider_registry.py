"""Read-only loader for ``data/registry/threat_intelligence_providers.json``."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from backend.app.core.config import PROJECT_ROOT

DEFAULT_PROVIDERS_REGISTRY_PATH = (
    PROJECT_ROOT / "data" / "registry" / "threat_intelligence_providers.json"
)


@lru_cache(maxsize=4)
def load_provider_inventory(
    path_str: str = str(DEFAULT_PROVIDERS_REGISTRY_PATH),
) -> dict[str, Any]:
    """Load the static provider terms & metadata inventory (contains zero API keys)."""
    path = Path(path_str)
    if not path.exists():
        return {"providers": [], "registry_version": "unavailable"}
    return json.loads(path.read_text(encoding="utf-8"))
