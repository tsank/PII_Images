from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class ProbabilityMode(str, Enum):
    PROVISIONAL = "provisional"
    EMPIRICAL = "empirical"


class ProbabilityEstimate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    probability: float = Field(ge=0.0, le=1.0)
    mode: ProbabilityMode = ProbabilityMode.PROVISIONAL
    method: str
    raw_confidences: list[float] = Field(default_factory=list)
    independent_families: list[str] = Field(default_factory=list)
    dependency_summary: str = ""


class CalibrationSample(BaseModel):
    model_config = ConfigDict(extra="forbid")

    score: float = Field(ge=0.0, le=1.0)
    label: bool
