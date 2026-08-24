from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AttackStatus(str, Enum):
    SUCCESS = "ATTACK_SUCCESS"
    FAILURE = "ATTACK_FAILURE"
    INCONCLUSIVE = "ATTACK_INCONCLUSIVE"
    ERROR = "ATTACK_ERROR"
    UNAVAILABLE = "ATTACK_UNAVAILABLE"


class AttackResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AttackStatus
    findings: list[Any] = Field(default_factory=list)
    latency_ms: float = 0.0
    attack_family: str
    variant: str
    error: str | None = None
