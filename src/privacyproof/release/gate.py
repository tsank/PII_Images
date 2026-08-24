from __future__ import annotations

from typing import Any

from privacyproof.domain.enums import DecisionAction
from .models import CapabilityEnvelope, ReleaseDecisionState, ReleaseGateResult


def assess_capability_envelope(assessments: list[dict[str, Any]], *, complex_image: bool) -> CapabilityEnvelope:
    statuses = {str(item.get("status", "UNAVAILABLE")).upper() for item in assessments}
    if complex_image:
        if not assessments:
            return CapabilityEnvelope.OUTSIDE_VALIDATED_ENVELOPE
        return CapabilityEnvelope.OUTSIDE_VALIDATED_ENVELOPE if {"PARTIAL", "UNAVAILABLE"} & statuses else CapabilityEnvelope.PARTIALLY_SUPPORTED
    if "UNAVAILABLE" in statuses:
        return CapabilityEnvelope.PARTIALLY_SUPPORTED
    if "PARTIAL" in statuses:
        return CapabilityEnvelope.PARTIALLY_SUPPORTED
    return CapabilityEnvelope.SUPPORTED


def evaluate_release_gate(*, closure_status: str, coverage: float | None, decisions: list[dict[str, Any]], verification: dict[str, Any], critic: dict[str, Any], attacks: dict[str, Any], utility_score: float | None, assurance: list[dict[str, Any]], mandatory_capabilities: list[str], capability_envelope: CapabilityEnvelope, complex_image: bool) -> ReleaseGateResult:
    reasons: list[str] = []
    codes: list[str] = []
    if closure_status != "ACHIEVED":
        codes.append("CLOSURE_NOT_ACHIEVED")
        reasons.append("privacy closure was not achieved")
    if verification.get("hard_zero_residual_count", 0):
        codes.append("HARD_ZERO_RESIDUAL")
    if coverage is not None and coverage < 1.0:
        codes.append("COVERAGE_INCOMPLETE")
    if any(item.get("action") == DecisionAction.REVIEW.value for item in decisions):
        codes.append("REVIEW_UNRESOLVED")
    if verification.get("status") in {"verification_error", "VERIFICATION_ERROR"}:
        codes.append("VERIFICATION_ERROR")
    if attacks.get("successful", 0):
        codes.append("ATTACK_RECOVERY")
    if utility_score is not None and utility_score < 0.5:
        codes.append("UTILITY_REQUIREMENT_FAILED")
    if critic.get("over_redaction_count", 0) and critic.get("over_redaction_count", 0) > critic.get("under_redaction_count", 0):
        codes.append("UTILITY_REQUIREMENT_FAILED")
    by_name = {str(item.get("capability")): str(item.get("status", "UNAVAILABLE")).upper() for item in assurance}
    missing = [name for name in mandatory_capabilities if by_name.get(name) != "AVAILABLE"]
    if missing:
        codes.append("ASSURANCE_INCOMPLETE")
        reasons.append(f"mandatory capabilities incomplete: {', '.join(missing)}")
    if capability_envelope == CapabilityEnvelope.OUTSIDE_VALIDATED_ENVELOPE:
        codes.append("OUTSIDE_VALIDATED_CAPABILITY")
        reasons.append("image is outside the validated V1 capability envelope")
    codes = list(dict.fromkeys(codes))
    if not codes:
        return ReleaseGateResult(decision=ReleaseDecisionState.APPROVED, capability_envelope=capability_envelope)
    if "REVIEW_UNRESOLVED" in codes and not {"CLOSURE_NOT_ACHIEVED", "ASSURANCE_INCOMPLETE", "OUTSIDE_VALIDATED_CAPABILITY", "HARD_ZERO_RESIDUAL", "ATTACK_RECOVERY"} & set(codes):
        decision = ReleaseDecisionState.REVIEW_REQUIRED
    else:
        decision = ReleaseDecisionState.DENIED
    return ReleaseGateResult(decision=decision, reason_codes=codes, reasons=reasons or ["release criteria were not satisfied"], capability_envelope=capability_envelope)
