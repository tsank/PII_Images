from privacyproof.closure.evaluator import evaluate_closure
from privacyproof.closure.models import CapabilityAssessment, ClosureInput


def test_clean_state_achieves_closure() -> None:
    result = evaluate_closure(ClosureInput())
    assert result.status == "ACHIEVED"


def test_residual_state_remediates_then_blocks_at_budget() -> None:
    assert evaluate_closure(ClosureInput(hard_zero_residual_count=1, loop_count=0, max_loop_count=3)).status == "REMEDIATION_REQUIRED"
    assert evaluate_closure(ClosureInput(hard_zero_residual_count=1, loop_count=3, max_loop_count=3)).status == "BLOCKED"


def test_verifier_error_cannot_achieve_closure() -> None:
    result = evaluate_closure(ClosureInput(verifier_error=True))
    assert result.status == "REMEDIATION_REQUIRED"
    assert "verification" in result.reason


def test_unavailable_mandatory_capability_cannot_achieve_closure() -> None:
    result = evaluate_closure(ClosureInput(capabilities=[CapabilityAssessment(capability="handwriting", status="UNAVAILABLE")], mandatory_capabilities=["handwriting"]))

    assert result.status == "REMEDIATION_REQUIRED"
    assert "ASSURANCE_INCOMPLETE" in result.reason_codes


def test_optional_partial_capability_does_not_block_clean_closure() -> None:
    result = evaluate_closure(ClosureInput(capabilities=[CapabilityAssessment(capability="signature", status="PARTIAL")], mandatory_capabilities=[]))

    assert result.status == "ACHIEVED"
