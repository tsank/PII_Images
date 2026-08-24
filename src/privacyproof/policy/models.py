from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from privacyproof.domain.enums import PIIType


class PrivacyPolicy(BaseModel):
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
    mandatory_capabilities: list[str] = Field(default_factory=list)

    @field_validator("supported_pii_categories", "hard_zero_classes")
    @classmethod
    def validate_categories(cls, value: list[PIIType]) -> list[PIIType]:
        return list(dict.fromkeys(value))

    @model_validator(mode="after")
    def validate_review_band(self) -> "PrivacyPolicy":
        if self.review_band_lower > self.review_band_upper:
            raise ValueError("review_band_lower must be less than or equal to review_band_upper")
        return self

    @field_validator("category_costs")
    @classmethod
    def validate_category_costs(cls, value: dict[str, dict[str, float]]) -> dict[str, dict[str, float]]:
        for category, costs in value.items():
            if not isinstance(costs, dict):
                raise ValueError(f"costs for category {category} must be a dict")
            if "fn_cost" not in costs or "fp_cost" not in costs:
                raise ValueError(f"category {category} must define fn_cost and fp_cost")
            if costs["fn_cost"] < 0 or costs["fp_cost"] < 0:
                raise ValueError(f"category {category} costs must be non-negative")
        return value

    def get_category_costs(self, category: PIIType) -> dict[str, float]:
        key = category.value
        if key not in self.category_costs:
            return {"fn_cost": 1.0, "fp_cost": 1.0}
        return self.category_costs[key]

    def is_hard_zero(self, category: PIIType) -> bool:
        return category in self.hard_zero_classes

    def review_band(self) -> tuple[float, float]:
        return (self.review_band_lower, self.review_band_upper)
