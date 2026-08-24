from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ReleaseDecisionState(str, Enum):
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    NOT_EVALUATED = "NOT_EVALUATED"


class CapabilityEnvelope(str, Enum):
    SUPPORTED = "SUPPORTED"
    PARTIALLY_SUPPORTED = "PARTIALLY_SUPPORTED"
    OUTSIDE_VALIDATED_ENVELOPE = "OUTSIDE_VALIDATED_ENVELOPE"


class ReleaseGateResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: ReleaseDecisionState
    reason_codes: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    capability_envelope: CapabilityEnvelope


class PrivacyProofRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    certificate_id: str
    run_id: str
    issued_at: str
    certificate_version: str = "1.0"
    certificate_status: str
    policy_version: str
    task_profile: str
    source_artifact_id: str
    source_sha256: str
    sanitized_artifact_id: str | None = None
    sanitized_sha256: str | None = None
    closure_status: str
    release_decision: ReleaseDecisionState
    release_reason_codes: list[str] = Field(default_factory=list)
    capability_envelope: CapabilityEnvelope
    capability_assessment_summary: list[dict[str, Any]] = Field(default_factory=list)
    findings_summary: dict[str, Any] = Field(default_factory=dict)
    decisions_summary: dict[str, Any] = Field(default_factory=dict)
    sanitization_summary: dict[str, Any] = Field(default_factory=dict)
    verification_summary: dict[str, Any] = Field(default_factory=dict)
    critic_summary: dict[str, Any] = Field(default_factory=dict)
    attack_summary: dict[str, Any] = Field(default_factory=dict)
    utility_summary: dict[str, Any] = Field(default_factory=dict)
    artifact_lineage: list[dict[str, Any]] = Field(default_factory=list)
    remediation_iterations: int = 0
    limitations: list[str] = Field(default_factory=list)
