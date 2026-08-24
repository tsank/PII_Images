from __future__ import annotations

import hashlib
import json
from pathlib import Path
from time import perf_counter
from typing import Any, Protocol

from privacyproof.domain.enums import EvidenceType, FindingSource
from privacyproof.domain.models import PIIFinding
from .base import MultimodalPIIDiscoverer
from .models import VLMDiscoveryItem, VLMDiscoveryResponse, VLMRequestMetadata
from .prompts import PROMPT_VERSION, VERIFICATION_PROMPT_VERSION


class VLMProvider(Protocol):
    provider_name: str
    model: str

    def discover_structured(self, image_path: Path, prompt: str) -> VLMDiscoveryResponse:
        ...


class VLMDiscovery:
    provider_name = "provider-neutral"

    def __init__(self, provider: VLMProvider, cache_dir: Path = Path("artifacts/cache/vlm")):
        self.provider = provider
        self.cache_dir = Path(cache_dir)
        self.prompt_version = PROMPT_VERSION

    @property
    def model(self) -> str:
        return self.provider.model

    def _cache_path(self, image_path: Path) -> Path:
        digest = hashlib.sha256(image_path.read_bytes()).hexdigest()
        key = hashlib.sha256(f"{digest}:{self.model}:{self.prompt_version}".encode()).hexdigest()
        return self.cache_dir / f"{key}.json"

    def discover(self, image_path: Path, *, force_refresh: bool = False) -> tuple[list[PIIFinding], VLMRequestMetadata]:
        cache_path = self._cache_path(image_path)
        if cache_path.exists() and not force_refresh:
            response = VLMDiscoveryResponse.model_validate_json(cache_path.read_text(encoding="utf-8"))
            return self._convert(response), VLMRequestMetadata(model=self.model, prompt_version=self.prompt_version, request_count=0, cache_hit=True, usage=response.usage)
        started = perf_counter()
        response = self.provider.discover_structured(image_path, self._prompt())
        response.model = response.model or self.model
        response.prompt_version = response.prompt_version or self.prompt_version
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(response.model_dump_json(indent=2) + "\n", encoding="utf-8")
        metadata = VLMRequestMetadata(model=self.model, prompt_version=self.prompt_version, latency_ms=(perf_counter() - started) * 1000, usage=response.usage)
        return self._convert(response), metadata

    @staticmethod
    def _prompt() -> str:
        from .prompts import PRIVACY_DISCOVERY_PROMPT
        return PRIVACY_DISCOVERY_PROMPT

    def verify(self, image_path: Path) -> tuple[list[PIIFinding], VLMRequestMetadata]:
        started = perf_counter()
        from .prompts import PRIVACY_VERIFICATION_PROMPT
        response = self.provider.discover_structured(image_path, PRIVACY_VERIFICATION_PROMPT)
        response.model = response.model or self.model
        response.prompt_version = VERIFICATION_PROMPT_VERSION
        return self._convert(response), VLMRequestMetadata(model=self.model, prompt_version=VERIFICATION_PROMPT_VERSION, latency_ms=(perf_counter() - started) * 1000, usage=response.usage)

    def _convert(self, response: VLMDiscoveryResponse) -> list[PIIFinding]:
        findings: list[PIIFinding] = []
        for index, item in enumerate(response.findings):
            findings.append(PIIFinding(
                id=f"multimodal_vlm:{index}:{item.category.value}",
                category=item.category,
                subtype=item.subtype,
                confidence=item.confidence,
                pii_probability=0.0,
                source=FindingSource.VLM,
                detector_name=f"multimodal_vlm:{self.model}",
                evidence_type=EvidenceType.VLM,
                location=item.bbox,
                text_excerpt=item.visible_value,
                context_note=item.contextual_relationship or item.evidence_description,
                raw_evidence_ref=f"vlm:{self.prompt_version}",
                hard_zero_flag=False,
                status="review_recommended" if item.recommended_review else "open",
            ))
        return findings


def parse_response(payload: str | dict[str, Any]) -> VLMDiscoveryResponse:
    try:
        if isinstance(payload, str):
            return VLMDiscoveryResponse.model_validate_json(payload)
        return VLMDiscoveryResponse.model_validate(payload)
    except Exception as exc:
        raise ValueError("malformed structured VLM response") from exc
