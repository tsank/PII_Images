from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from privacyproof.domain.models import CriticFinding


class CriticResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[CriticFinding] = Field(default_factory=list)
    under_redaction_count: int = 0
    over_redaction_count: int = 0
    latency_ms: float = 0.0
