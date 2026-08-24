from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from privacyproof.domain.models import ArtifactVersion, BlindVerificationFinding, CoverageVerificationFinding, UtilityFinding


class VerificationStatus:
    VERIFIED_CLEAN = "verified_clean"
    RESIDUAL_FOUND = "residual_found"
    VERIFICATION_ERROR = "verification_error"
    VERIFICATION_UNAVAILABLE = "verification_unavailable"


class BlindVerificationInput(BaseModel):
    """Only sanitized artifact state is permitted at this boundary."""
    model_config = ConfigDict(extra="forbid")

    artifact_version: ArtifactVersion
    sanitized_metadata: dict[str, Any] = Field(default_factory=dict)
    mime_type: str = "image/png"
    width: int | None = None
    height: int | None = None

    @property
    def artifact_path(self) -> Path:
        return Path(self.artifact_version.artifact_ref or "")


class BlindVerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    findings: list[BlindVerificationFinding] = Field(default_factory=list)
    latency_by_verifier_ms: dict[str, float] = Field(default_factory=dict)
    error: str | None = None


class CoverageVerificationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    original_finding_ids: list[str] = Field(default_factory=list)
    protected_finding_ids: list[str] = Field(default_factory=list)
    preserved_finding_ids: list[str] = Field(default_factory=list)
    review_finding_ids: list[str] = Field(default_factory=list)
    failed_action_finding_ids: list[str] = Field(default_factory=list)
    sanitized_artifact_version: ArtifactVersion
    residual_finding_ids: list[str] = Field(default_factory=list)


class CoverageVerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[CoverageVerificationFinding] = Field(default_factory=list)
    coverage_percentage: float = Field(ge=0.0, le=1.0)


class UtilityVerificationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_version: ArtifactVersion
    required_fields: dict[str, str] = Field(default_factory=dict)
    optional_fields: dict[str, str] = Field(default_factory=dict)


class UtilityVerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[UtilityFinding] = Field(default_factory=list)
    task_utility_score: float = Field(ge=0.0, le=1.0)
    required_fields_lost: list[str] = Field(default_factory=list)
    partially_recoverable_fields: list[str] = Field(default_factory=list)
    exact_recovered_fields: list[str] = Field(default_factory=list)
    normalized_recovered_fields: list[str] = Field(default_factory=list)
