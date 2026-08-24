from pathlib import Path

from privacyproof.domain.enums import DecisionAction, PIIType
from privacyproof.domain.models import PIIFinding, RedactionDecision
from privacyproof.sanitization.planner import build_redaction_plan
from privacyproof.evaluation.realistic_diagnostic import run_realistic_diagnostic
from privacyproof.closure.evaluator import evaluate_closure
from privacyproof.closure.models import ClosureInput


def test_protect_without_geometry_is_explicitly_unplannable() -> None:
    finding = PIIFinding(id="phone", category=PIIType.PHONE, confidence=1.0)
    plan = build_redaction_plan([RedactionDecision(id="d1", finding_id="phone", action=DecisionAction.PROTECT)], {"phone": finding})

    assert plan.actions == []
    assert plan.unplannable_protect_ids == ["phone"]
    assert "PROTECT_UNLOCALIZED:phone" in plan.precedence_notes


def test_realistic_diagnostic_artifact_exists() -> None:
    diagnostic = run_realistic_diagnostic(Path("data/benchmark_v1"), Path("/tmp/realistic-remediation-diagnostic.json"))

    assert diagnostic["case_id"] == "tier3_office_expense_review_001"
    assert diagnostic["localized_occurrence_count"] <= diagnostic["detected_occurrence_count"]
    assert diagnostic["final_closure"] in {"BLOCKED", "REMEDIATION_REQUIRED", "ACHIEVED"}


def test_no_progress_is_fail_closed() -> None:
    result = evaluate_closure(ClosureInput(no_progress=True, loop_count=0, max_loop_count=3))
    assert result.status == "BLOCKED"
    assert "NO_PROGRESS" in result.reason_codes
