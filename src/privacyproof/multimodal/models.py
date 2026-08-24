from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from privacyproof.domain.enums import PIIType


class VLMDiscoveryItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category: PIIType
    subtype: str | None = None
    visible_value: str | None = None
    confidence: float = Field(ge=0.0, le=1.0)
    bbox: tuple[float, float, float, float] | None = None
    evidence_description: str = ""
    source_channel: str = "visual"
    contextual_relationship: str | None = None
    direct_or_contextual: str = "direct"
    uncertainty_reason: str | None = None
    recommended_review: bool = False


class VLMDiscoveryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[VLMDiscoveryItem] = Field(default_factory=list)
    model: str | None = None
    prompt_version: str | None = None
    usage: dict[str, Any] = Field(default_factory=dict)


class VLMRequestMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model: str
    prompt_version: str
    request_count: int = 1
    latency_ms: float = 0.0
    cache_hit: bool = False
    usage: dict[str, Any] = Field(default_factory=dict)
    estimated_cost: float | None = None
