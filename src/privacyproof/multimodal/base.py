from __future__ import annotations

from pathlib import Path
from typing import Protocol

from privacyproof.domain.models import PIIFinding
from .models import VLMRequestMetadata


class MultimodalPIIDiscoverer(Protocol):
    provider_name: str
    model: str
    prompt_version: str

    def discover(self, image_path: Path, *, force_refresh: bool = False) -> tuple[list[PIIFinding], VLMRequestMetadata]:
        ...
