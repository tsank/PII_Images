from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class AnalyzeOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["base", "protected"] = "protected"
    task_profile: str = "expense_claim_verification"
    policy_profile: str = "benchmark_v1"


class AnalyzeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    mode: str
    status: str
    original_image_url: str
    sanitized_image_url: str | None = None
    findings: list[dict[str, Any]] = Field(default_factory=list)
    decisions: list[dict[str, Any]] = Field(default_factory=list)
    verification: dict[str, Any]
    critic: dict[str, Any]
    attacks: dict[str, Any]
    closure: dict[str, Any]
    lineage: list[dict[str, Any]] = Field(default_factory=list)
    latency: dict[str, float] = Field(default_factory=dict)
    assurance: list[dict[str, Any]] = Field(default_factory=list)
    escalation_required: bool = False
    escalation_reasons: list[str] = Field(default_factory=list)
    error: str | None = None
    release_decision: str = "NOT_EVALUATED"
    release_reason_codes: list[str] = Field(default_factory=list)
    certificate_status: str = "NOT_ISSUED"
    privacyproof: dict[str, Any] | None = None
    sanitized_download_url: str | None = None
    capability_envelope: str = "NOT_EVALUATED"
    capability_assurance: list[dict[str, Any]] = Field(default_factory=list)
