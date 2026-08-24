from __future__ import annotations

from privacyproof.domain.enums import DecisionAction


def route_after_policy(state: dict) -> str:
    decisions = state["privacy"].decision_records
    if any(decision.action == DecisionAction.REVIEW for decision in decisions):
        if state.get("review_iterations", 0) >= 1:
            return "verify"
        return "review"
    if any(decision.action == DecisionAction.PROTECT for decision in decisions):
        return "protect"
    return "preserve"


def route_after_closure(state: dict) -> str:
    if state.get("no_progress"):
        return "end"
    closure_status = state["privacy"].closure_status
    status = closure_status.value if hasattr(closure_status, "value") else str(closure_status)
    if status == "ACHIEVED":
        return "end"
    if status == "REMEDIATION_REQUIRED" and state["privacy"].loop_count < state["privacy"].max_loop_count:
        return "correct"
    return "end"