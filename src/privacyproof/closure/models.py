from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class CapabilityAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    capability: str
    status: str
    source: str = "deterministic"
    reason: str = ""


class ClosureHistoryRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    iteration: int
    artifact_version_id: str | None = None
    residual_count: int = 0
    hard_zero_residual_count: int = 0
    coverage_status: dict[str, int] = Field(default_factory=dict)
    utility_score: float | None = None
    decisions: list[str] = Field(default_factory=list)
    corrective_actions: list[str] = Field(default_factory=list)
    status: str
    reason: str
    reason_codes: list[str] = Field(default_factory=list)
    critic_under_count: int = 0
    critic_over_count: int = 0
    attack_attempts: int = 0
    attack_successes: int = 0
    successful_attack_families: list[str] = Field(default_factory=list)
    timestamp: str


class ClosureInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    residual_count: int = 0
    hard_zero_residual_count: int = 0
    coverage_percentage: float = 1.0
    coverage_states: dict[str, int] = Field(default_factory=dict)
    utility_score: float | None = None
    utility_threshold: float = 0.5
    unresolved_reviews: int = 0
    verifier_error: bool = False
    loop_count: int = 0
    max_loop_count: int = 3
    critic_under_count: int = 0
    critic_over_count: int = 0
    attack_success_count: int = 0
    mandatory_attack_failure: bool = False
    no_progress: bool = False
    capabilities: list[CapabilityAssessment] = Field(default_factory=list)
    mandatory_capabilities: list[str] = Field(default_factory=list)


class ClosureResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    reason: str
    closure_score: float = Field(ge=0.0, le=1.0)
    actionable_residual_findings: int = 0
    reasons: list[str] = Field(default_factory=list)
    reason_codes: list[str] = Field(default_factory=list)
