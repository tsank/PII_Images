from __future__ import annotations

from typing import Any, TypedDict

from privacyproof.domain.models import FusedPIIEvidence, PrivacyState


class GraphState(TypedDict, total=False):
    privacy: PrivacyState
    image_path: str
    metadata: dict[str, Any]
    policy: Any
    task_profile: Any
    fused_evidence: list[FusedPIIEvidence]
    current_plan: Any
    sanitization_result: Any
    verification_result: Any
    coverage_result: Any
    utility_result: Any
    errors: list[dict[str, str]]
    provider_status: str
    provider_error: str | None
    review_iterations: int
    stagnation_warnings: list[str]
    oracle_mode: bool
    oracle_case: Any
    route: str
    closure_result: Any
    vlm_findings: list[Any]
    no_progress: bool
    critic_result: Any
    attack_results: list[Any]
    original_finding_ids: list[str]
    executed_action_finding_ids: list[str]
    capability_assessments: list[Any]
    escalation_required: bool
    escalation_reasons: list[str]
    vlm_request: Any
    vlm_verification: Any
    vlm_discoverer: Any