from __future__ import annotations

from privacyproof.closure.models import ClosureInput, ClosureResult


def evaluate_closure(input_data: ClosureInput) -> ClosureResult:
    reasons: list[str] = []
    reason_codes: list[str] = []
    insufficient = [item.capability for item in input_data.capabilities if item.capability in input_data.mandatory_capabilities and item.status in {"UNAVAILABLE", "PARTIAL"}]
    if insufficient:
        reasons.append(f"required privacy capabilities are incomplete: {', '.join(insufficient)}")
        reason_codes.append("ASSURANCE_INCOMPLETE")
    if input_data.verifier_error:
        reasons.append("mandatory verification failed")
        reason_codes.append("VERIFICATION_ERROR")
    if input_data.hard_zero_residual_count:
        reasons.append("hard-zero residual privacy findings remain")
        reason_codes.append("HARD_ZERO_RESIDUAL")
    if input_data.residual_count:
        reasons.append("residual privacy findings remain")
        reason_codes.append("RESIDUAL_PII")
    if input_data.coverage_percentage < 1.0:
        reasons.append("coverage is incomplete")
        reason_codes.append("COVERAGE_INCOMPLETE")
    if input_data.coverage_states.get("REVIEW_PENDING", 0):
        reasons.append("review items remain unresolved")
        reason_codes.append("REVIEW_UNRESOLVED")
    if input_data.utility_threshold > 0.0 and input_data.utility_score is not None and input_data.utility_score < input_data.utility_threshold:
        reasons.append("utility is below the configured threshold")
        reason_codes.append("UTILITY_LOST")
    if input_data.critic_under_count:
        reasons.append("under-redaction critic findings remain")
        reason_codes.append("CRITIC_UNDER_REDACTION")
    if input_data.attack_success_count or input_data.mandatory_attack_failure:
        reasons.append("adversarial privacy evidence prevents closure")
        reason_codes.append("ATTACK_SUCCESS")
    if input_data.no_progress:
        reasons.append("no executable remediation progress")
        reason_codes.append("NO_PROGRESS")
    if input_data.no_progress:
        status = "BLOCKED"
    elif reasons:
        status = "BLOCKED" if input_data.loop_count >= input_data.max_loop_count else "REMEDIATION_REQUIRED"
    else:
        status = "ACHIEVED"
    score = 1.0 if not reasons else max(0.0, 1.0 - len(reasons) / 5.0)
    if status == "BLOCKED":
        reason_codes.append("LOOP_LIMIT_EXCEEDED")
    return ClosureResult(status=status, reason="; ".join(reasons) if reasons else "all configured closure requirements satisfied", closure_score=score, actionable_residual_findings=input_data.residual_count, reasons=reasons, reason_codes=reason_codes)
