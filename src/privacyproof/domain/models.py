from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .enums import (
    ArtifactType,
    ClosureStatus,
    DecisionAction,
    EvidenceType,
    FindingSource,
    Optionality,
    PIIType,
    ReleaseDecision,
)


class PrivacyState(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    image_id: str
    task_profile_id: str | None = None
    policy_version: str | None = None
    benchmark_or_production_profile: str = "benchmark"
    current_stage: str = "NOT_STARTED"
    loop_count: int = 0
    max_loop_count: int = 3
    closure_status: ClosureStatus = ClosureStatus.NOT_EVALUATED
    closure_history: list[str] = Field(default_factory=list)
    artifact_lineage: list[str] = Field(default_factory=list)
    input_context: dict[str, Any] = Field(default_factory=dict)
    raw_findings: list["PIIFinding"] = Field(default_factory=list)
    fused_findings: list["PIIFinding"] = Field(default_factory=list)
    contextual_findings: list["PIIFinding"] = Field(default_factory=list)
    decision_records: list["RedactionDecision"] = Field(default_factory=list)
    redaction_plan: list["RedactionAction"] = Field(default_factory=list)
    artifact_versions: list["ArtifactVersion"] = Field(default_factory=list)
    blind_verification_findings: list["BlindVerificationFinding"] = Field(default_factory=list)
    coverage_verification_findings: list["CoverageVerificationFinding"] = Field(default_factory=list)
    utility_findings: list["UtilityFinding"] = Field(default_factory=list)
    critic_findings: list["CriticFinding"] = Field(default_factory=list)
    attack_findings: list["AttackFinding"] = Field(default_factory=list)
    privacy_metrics: "PrivacyMetrics | None" = None
    utility_metrics: "UtilityMetrics | None" = None
    latency_by_stage: dict[str, float] = Field(default_factory=dict)
    release_decision: ReleaseDecision | None = None
    privacy_certificate_ref: str | None = None


class ImageAsset(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, populate_by_name=True)

    asset_id: str = Field(default="", alias="id")
    path: str = Field(default="", alias="file_ref")
    file_ref: str | None = None
    filename: str = ""
    mime_type: str = "image/jpeg"
    hash: str = ""
    checksum: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    exif: dict[str, Any] = Field(default_factory=dict)
    source_context: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime | None = None
    provenance_ref: str | None = None
    artifact_type: ArtifactType = ArtifactType.IMAGE
    width: int | None = None
    height: int | None = None

    @property
    def id(self) -> str:
        return self.asset_id

    @model_validator(mode="before")
    @classmethod
    def normalize_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "asset_id" not in data and "id" in data:
                data = {**data, "asset_id": data["id"]}
            if "path" not in data and "file_ref" in data:
                data = {**data, "path": data["file_ref"]}
            if "hash" not in data and "checksum" in data:
                data = {**data, "hash": data["checksum"]}
            if "checksum" not in data and "hash" in data:
                data = {**data, "checksum": data["hash"]}
        return data

    @field_validator("hash")
    @classmethod
    def validate_hash(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("hash must not be empty")
        return value


class ArtifactVersion(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, populate_by_name=True)

    version_id: str
    asset_id: str | None = None
    artifact_ref: str | None = None
    parent_version_id: str | None = None
    version_number: int = Field(default=0, ge=0)
    artifact_type: ArtifactType = ArtifactType.ORIGINAL
    asset_hash: str | None = None
    hash: str = ""
    metadata_hash: str | None = None
    created_by_stage: str = "ingest_image"
    reason: str = ""
    timestamp: datetime | None = None
    created_at: datetime | str | None = None

    @model_validator(mode="before")
    @classmethod
    def normalize_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "asset_hash" not in data and "hash" in data:
                data = {**data, "asset_hash": data["hash"]}
            if "artifact_ref" not in data and "path" in data:
                data = {**data, "artifact_ref": data["path"]}
            if "created_at" in data and "timestamp" not in data:
                data = {**data, "timestamp": data["created_at"]}
        return data

    @field_validator("created_at", mode="before")
    @classmethod
    def parse_created_at(cls, value: Any) -> Any:
        if value is None or isinstance(value, datetime):
            return value
        if isinstance(value, str):
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value


class PIIFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, populate_by_name=True)

    finding_id: str = Field(default="")
    id: str | None = None
    category: PIIType
    subtype: str | None = None
    severity: int = Field(default=1, ge=1, le=5)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    pii_probability: float = Field(default=0.0, ge=0.0, le=1.0)
    source: FindingSource = FindingSource.DETERMINISTIC_DETECTOR
    detector_name: str = ""
    evidence_type: EvidenceType = EvidenceType.DETERMINISTIC_DETECTOR
    bbox: tuple[float, float, float, float] | None = None
    text_excerpt: str | None = None
    metadata_key: str | None = None
    context_note: str | None = None
    raw_evidence_ref: str | None = None
    hard_zero_flag: bool = False
    fn_cost: float = Field(default=0.0, ge=0.0)
    fp_cost: float = Field(default=0.0, ge=0.0)
    preserve_expected_loss: float = Field(default=0.0, ge=0.0)
    protect_expected_loss: float = Field(default=0.0, ge=0.0)
    decision_margin: float = Field(default=0.0)
    status: str = "open"
    associated_policy_tags: list[str] = Field(default_factory=list)
    location: tuple[float, float, float, float] | None = None

    @property
    def pii_type(self) -> PIIType:
        return self.category

    @model_validator(mode="before")
    @classmethod
    def normalize_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "pii_type" in data and "category" not in data:
                data = {**data, "category": data["pii_type"]}
            if "category" in data and "pii_type" in data:
                data = {k: v for k, v in data.items() if k != "pii_type"}
            if "category" not in data and "pii_type" in data:
                data = {**data, "category": data["pii_type"]}
            if "finding_id" not in data and "id" in data:
                data = {**data, "finding_id": data["id"]}
            if "location" in data and "bbox" not in data:
                data = {**data, "bbox": data["location"]}
        return data

    @property
    def id_value(self) -> str:
        return self.finding_id

    @field_validator("confidence", "pii_probability")
    @classmethod
    def validate_probability(cls, value: float) -> float:
        if value < 0.0 or value > 1.0:
            raise ValueError("probability values must be in the range [0, 1]")
        return value


class FusedPIIEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    evidence_id: str
    group_id: str | None = None
    findings: list[PIIFinding] = Field(default_factory=list)
    deduplication_summary: str = ""
    evidence_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    correlation_summary: str = ""
    quasi_identifier_summary: str = ""
    normalized_values: list[str] = Field(default_factory=list)
    detector_families: list[str] = Field(default_factory=list)
    dependency_summary: str = ""
    provisional_probability: float | None = Field(default=None, ge=0.0, le=1.0)


class TaskUtilityRequirement(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    id: str
    field_name: str
    required_or_optional: Optionality = Optionality.REQUIRED
    weight: float = Field(default=1.0, ge=0.0)
    criticality: str = "medium"
    description: str = ""
    acceptable_loss_threshold: float = Field(default=0.0, ge=0.0)


class TaskProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, populate_by_name=True)

    id: str | None = None
    task_id: str | None = None
    name: str = ""
    downstream_task: str = ""
    required_fields: list[str] = Field(default_factory=list)
    optional_fields: list[str] = Field(default_factory=list)
    task_specific_constraints: dict[str, str] = Field(default_factory=dict)
    utility_weighting: dict[str, float] = Field(default_factory=dict)
    privacy_budget: float | None = None
    utility_threshold: float | None = None
    max_acceptable_risk: float = 0.1

    @model_validator(mode="before")
    @classmethod
    def normalize_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "id" not in data and "task_id" in data:
                data = {**data, "id": data["task_id"]}
            if "downstream_task" not in data and "task_name" in data:
                data = {**data, "downstream_task": data["task_name"]}
        return data

    @field_validator("utility_weighting")
    @classmethod
    def validate_utility_weights(cls, values: dict[str, float]) -> dict[str, float]:
        for key, value in values.items():
            if value < 0:
                raise ValueError(f"utility weight for {key} must be non-negative")
        return values


class RedactionDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, populate_by_name=True)

    id: str | None = None
    finding_id: str
    action: DecisionAction
    decision_threshold: float = Field(default=0.0, ge=0.0, le=1.0)
    expected_loss_preserve: float = Field(default=0.0, ge=0.0)
    expected_loss_protect: float = Field(default=0.0, ge=0.0)
    decision_margin: float = Field(default=0.0)
    rationale: str = ""
    escalation_required: bool = False
    precedence: int = 0
    release_decision: ReleaseDecision | None = None
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    required_actions: list["RedactionAction"] = Field(default_factory=list)
    pii_probability: float = Field(default=0.0, ge=0.0, le=1.0)
    fn_cost: float = Field(default=0.0, ge=0.0)
    fp_cost: float = Field(default=0.0, ge=0.0)
    review_band_lower: float = Field(default=0.4, ge=0.0, le=1.0)
    review_band_upper: float = Field(default=0.6, ge=0.0, le=1.0)
    hard_zero_flag: bool = False
    detector_families: list[str] = Field(default_factory=list)
    evidence_dependency_summary: str = ""
    probability_mode: str = "provisional"

    @model_validator(mode="before")
    @classmethod
    def normalize_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "id" not in data and "finding_id" in data:
                data = {**data, "id": f"decision_{data['finding_id']}"}
        return data


class RedactionAction(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    id: str | None = None
    action_type: str
    coordinates: tuple[float, float, float, float] | None = None
    bbox: tuple[float, float, float, float] | None = None
    region_id: str | None = None
    strength: float | None = None
    replacement_type: str = "opaque"
    reason: str = ""
    estimated_privacy_reduction: float = Field(default=0.0, ge=0.0)
    estimated_utility_impact: float = Field(default=0.0, ge=0.0)
    version_ref: str | None = None
    padding: int = Field(default=0, ge=0, le=32)

    @model_validator(mode="before")
    @classmethod
    def normalize_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "coordinates" in data and "bbox" not in data:
                data = {**data, "bbox": data["coordinates"]}
        return data

    @field_validator("strength")
    @classmethod
    def validate_strength(cls, value: float | None) -> float | None:
        if value is not None and value < 0:
            raise ValueError("strength must be non-negative")
        return value


class BlindVerificationFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    id: str
    verifier_name: str
    verifier_family: str
    residual_risk: float = Field(default=0.0, ge=0.0)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    finding_type: str = ""
    evidence_ref: str | None = None
    pass_fail: bool = True
    independent_of_redactor: bool = True
    notable_notes: str = ""
    artifact_version: str | None = None
    bbox: tuple[float, float, float, float] | None = None
    normalized_value: str | None = None


class CoverageVerificationFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    id: str
    original_finding_id: str
    terminal_state: str = ""
    matched_or_missing: bool = True
    coverage_status: str = ""
    residual_risk: float = Field(default=0.0, ge=0.0)
    evidence_ref: str | None = None


class UtilityFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    id: str
    metric_name: str
    value: float = Field(default=0.0)
    threshold: float = Field(default=0.0)
    pass_fail: bool = True
    field_impacted: str | None = None
    task_impact_score: float = Field(default=0.0)
    rationale: str = ""


class CriticFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    id: str
    critique_type: str
    under_redaction_or_over_redaction: Literal["under_redaction", "over_redaction"]
    severity: float = Field(default=0.0, ge=0.0)
    evidence_ref: str | None = None
    recommendation: str = ""
    affected_candidates: list[str] = Field(default_factory=list)
    structured_summary: str = ""
    affected_task_field: str | None = None
    recommended_policy_review: bool = False


class AttackFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    id: str
    attack_name: str
    attack_family: str
    success: bool = False
    recovered_signal: str = ""
    severity: float = Field(default=0.0, ge=0.0)
    evidence_ref: str | None = None
    suggested_remediation: str = ""
    attack_variant: str | None = None
    category: PIIType | None = None
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    artifact_version: str | None = None


class PrivacyMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    detection_recall: float = Field(default=0.0, ge=0.0, le=1.0)
    false_negative_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    residual_pii_count: int = Field(default=0, ge=0)
    residual_pii_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    severity_weighted_residual_risk: float = Field(default=0.0, ge=0.0)
    metadata_leakage_count: int = Field(default=0, ge=0)
    encoded_leakage_count: int = Field(default=0, ge=0)
    adversarial_attack_success_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    verifier_agreement: float = Field(default=0.0, ge=0.0, le=1.0)
    correction_iterations: int = Field(default=0, ge=0)
    latency_ms: float = Field(default=0.0, ge=0.0)


class UtilityMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    false_positive_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    over_redaction_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    task_utility_score: float = Field(default=0.0, ge=0.0, le=1.0)
    required_field_retention: float = Field(default=0.0, ge=0.0, le=1.0)
    utility_preservation_score: float = Field(default=0.0, ge=0.0, le=1.0)
    business_utility_score: float = Field(default=0.0, ge=0.0)


class ClosureEvaluation(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, populate_by_name=True)

    status: ClosureStatus = ClosureStatus.NOT_EVALUATED
    privacy_score: float = Field(default=0.0, ge=0.0, le=1.0)
    utility_score: float = Field(default=0.0, ge=0.0, le=1.0)
    residual_risk: float = Field(default=0.0, ge=0.0, le=1.0)
    requires_human_review: bool = False
    closure_score: float = Field(default=0.0, ge=0.0, le=1.0)
    actionable_residual_findings: int = Field(default=0, ge=0)
    validation_summary: str = ""
    loop_count: int = Field(default=0, ge=0)
    threshold_summary: str = ""

    @model_validator(mode="before")
    @classmethod
    def normalize_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "privacy_score" not in data and "closure_score" in data:
                data = {**data, "privacy_score": data["closure_score"]}
            if "utility_score" not in data and "utility_score" in data:
                data = {**data, "utility_score": data["utility_score"]}
        return data


class PrivacyCertificate(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, populate_by_name=True)

    certificate_id: str
    evaluation: ClosureEvaluation | None = None
    artifact_version: ArtifactVersion | None = None
    approved_by: str = ""
    artifact_hash: str = ""
    original_artifact_ref: str | None = None
    policy_version: str | None = None
    benchmark_or_production_profile: str = "benchmark"
    pii_classes_tested: list[str] = Field(default_factory=list)
    discovery_methods: list[str] = Field(default_factory=list)
    blind_verification_methods: list[str] = Field(default_factory=list)
    coverage_verification_methods: list[str] = Field(default_factory=list)
    adversarial_methods: list[str] = Field(default_factory=list)
    detector_versions: dict[str, str] = Field(default_factory=dict)
    model_versions: dict[str, str] = Field(default_factory=dict)
    thresholds: dict[str, float] = Field(default_factory=dict)
    privacy_metrics: PrivacyMetrics | None = None
    utility_metrics: UtilityMetrics | None = None
    closure_status: ClosureStatus = ClosureStatus.NOT_EVALUATED
    release_decision: ReleaseDecision | None = None
    evidence_package_ref: str | None = None
    artifact_lineage_ref: str | None = None

    @model_validator(mode="before")
    @classmethod
    def normalize_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "artifact_hash" not in data and "asset_hash" in data:
                data = {**data, "artifact_hash": data["asset_hash"]}
            if "artifact_hash" not in data and "artifact_version" in data and isinstance(data["artifact_version"], dict):
                artifact_version = data["artifact_version"]
                if "asset_hash" in artifact_version and "hash" in artifact_version:
                    data = {**data, "artifact_hash": artifact_version["asset_hash"] or artifact_version["hash"]}
        return data


class PrivacyPolicyModel(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    policy_id: str
    version: str
    benchmark_or_production_profile: str
    supported_pii_categories: list[PIIType] = Field(default_factory=list)
    hard_zero_classes: list[PIIType] = Field(default_factory=list)
    contextual_policy_rules: dict[str, str] = Field(default_factory=dict)
    severity_map: dict[str, int] = Field(default_factory=dict)
    category_costs: dict[str, dict[str, float]] = Field(default_factory=dict)
    thresholds: dict[str, float] = Field(default_factory=dict)
    max_remediation_loops: int = Field(default=3, ge=0)
    review_band_lower: float = Field(default=0.4, ge=0.0, le=1.0)
    review_band_upper: float = Field(default=0.6, ge=0.0, le=1.0)
    closure_requirements: dict[str, bool] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_review_band(self) -> "PrivacyPolicyModel":
        if self.review_band_lower > self.review_band_upper:
            raise ValueError("review_band_lower must be less than or equal to review_band_upper")
        return self


class ReviewBand(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    lower_bound: float = Field(default=0.4, ge=0.0, le=1.0)
    upper_bound: float = Field(default=0.6, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def validate_bounds(self) -> "ReviewBand":
        if self.lower_bound > self.upper_bound:
            raise ValueError("lower_bound must be less than or equal to upper_bound")
        return self


class PrivacyPolicy(PrivacyPolicyModel):
    """Compatibility alias kept for the project policy layer."""

    pass


class DecisionResult(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    action: DecisionAction
    expected_loss_preserve: float = Field(default=0.0, ge=0.0)
    expected_loss_protect: float = Field(default=0.0, ge=0.0)
    threshold: float = Field(default=0.0, ge=0.0, le=1.0)
    decision_margin: float = Field(default=0.0)
    rationale: str = ""
