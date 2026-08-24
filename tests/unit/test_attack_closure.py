from privacyproof.closure.evaluator import evaluate_closure
from privacyproof.closure.models import ClosureInput


def test_successful_attack_prevents_achievement() -> None:
    result = evaluate_closure(ClosureInput(attack_success_count=1))
    assert result.status == "REMEDIATION_REQUIRED"
    assert "ATTACK_SUCCESS" in result.reason_codes


def test_attack_unavailable_is_not_attack_success() -> None:
    result = evaluate_closure(ClosureInput())
    assert result.status == "ACHIEVED"
