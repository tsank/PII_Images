from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from privacyproof.domain.enums import Optionality, PIIType


class BenchmarkSet(str, Enum):
    CONTROLLED = "CONTROLLED"
    CHALLENGE = "CHALLENGE"


class BenchmarkTier(str, Enum):
    TIER1_CLEAN = "TIER1_CLEAN"
    TIER2_CONTROLLED_ADVERSARIAL = "TIER2_CONTROLLED_ADVERSARIAL"
    TIER3_CHALLENGE = "TIER3_CHALLENGE"


class GenerationMethod(str, Enum):
    PROGRAMMATIC = "PROGRAMMATIC"
    IMPORTED = "IMPORTED"


class SourceChannel(str, Enum):
    PRINTED_TEXT = "printed_text"
    HANDWRITTEN_TEXT = "handwritten_text"
    FACE = "face"
    BADGE = "badge"
    QR = "qr"
    BARCODE = "barcode"
    METADATA = "metadata"
    FILENAME = "filename"
    HIDDEN_TEXT = "hidden_text"
    REFLECTION_BACKGROUND = "reflection_background"
    CONTEXTUAL_QUASI_IDENTIFIER = "contextual_quasi_identifier"


class BenchmarkActionExpectation(str, Enum):
    PRESERVE = "PRESERVE"
    PROTECT = "PROTECT"
    REVIEW = "REVIEW"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class GroundTruthPII(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ground_truth_id: str
    category: PIIType
    subtype: str | None = None
    value: str | None = None
    synthetic_token: str | None = None
    direct_or_contextual: str = "direct"
    severity: int = Field(default=1, ge=1, le=5)
    hard_zero_expected: bool = False
    source_channel: SourceChannel
    expected_location: str | None = None
    bbox: tuple[int, int, int, int] | None = None
    metadata_key: str | None = None
    encoded_payload: str | None = None
    visible_or_hidden: str = "visible"
    benchmark_action_expectation: BenchmarkActionExpectation = BenchmarkActionExpectation.NOT_APPLICABLE
    related_utility_field: str | None = None

    @field_validator("bbox")
    @classmethod
    def validate_bbox(cls, value: tuple[int, int, int, int] | None) -> tuple[int, int, int, int] | None:
        if value is not None and (value[2] <= value[0] or value[3] <= value[1]):
            raise ValueError("bbox must have positive width and height")
        return value


class GroundTruthUtilityField(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field_name: str
    expected_value: str
    required_or_optional: Optionality = Optionality.REQUIRED
    weight: float = Field(ge=0.0)
    criticality: str = "medium"
    source_location: str | None = None
    must_be_preserved: bool = True
    acceptable_transformation: str | None = None


class BenchmarkManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    tier: BenchmarkTier = BenchmarkTier.TIER1_CLEAN
    benchmark_set: BenchmarkSet
    image_ref: str
    manifest_ref: str
    task_profile_id: str
    privacy_policy_id: str
    random_seed: int | None = None
    generation_method: GenerationMethod
    expected_pii: list[GroundTruthPII] = Field(default_factory=list)
    expected_utility_fields: list[GroundTruthUtilityField] = Field(default_factory=list)
    metadata_ground_truth: dict[str, Any] = Field(default_factory=dict)
    challenge_tags: list[str] = Field(default_factory=list)
    notes: str = ""
    artifact_hash: str | None = None
    ground_truth_completeness: float = Field(default=1.0, ge=0.0, le=1.0)
    expected_attack_surfaces: list[str] = Field(default_factory=list)
    visual_channels: list[str] = Field(default_factory=list)
    annotation_notes: str = ""


class BenchmarkCase(BenchmarkManifest):
    """Typed benchmark case; manifest data is the source of truth."""


class BenchmarkCollection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    benchmark_version: str
    synthetic_only: bool = True
    cases: list[BenchmarkCase] = Field(default_factory=list)


class BenchmarkValidationIssue(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str | None = None
    code: str
    message: str


class BenchmarkValidationReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    valid: bool
    case_count: int = Field(ge=0)
    issues: list[BenchmarkValidationIssue] = Field(default_factory=list)


class MetricResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    true_positive: int = Field(default=0, ge=0)
    false_positive: int = Field(default=0, ge=0)
    false_negative: int = Field(default=0, ge=0)
    true_negative: int | None = Field(default=None, ge=0)
    precision: float | None = Field(default=None, ge=0.0, le=1.0)
    recall: float | None = Field(default=None, ge=0.0, le=1.0)
    false_negative_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    false_positive_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    residual_pii_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    over_redaction_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    task_utility: float | None = Field(default=None, ge=0.0, le=1.0)
    severity_weighted_privacy_risk: float | None = Field(default=None, ge=0.0)
