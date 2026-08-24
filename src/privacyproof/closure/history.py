from __future__ import annotations

from datetime import datetime, timezone

from .models import ClosureHistoryRecord


def append_history(state: dict, *, status: str, reason: str, reason_codes: list[str] | None = None, residual_count: int, hard_zero_residual_count: int, coverage_status: dict[str, int], utility_score: float | None, decisions: list[str], corrective_actions: list[str], critic_under_count: int = 0, critic_over_count: int = 0, attack_attempts: int = 0, attack_successes: int = 0, successful_attack_families: list[str] | None = None) -> dict:
    history = list(state["privacy"].closure_history)
    record = ClosureHistoryRecord(iteration=state["privacy"].loop_count, artifact_version_id=state["privacy"].artifact_lineage[-1] if state["privacy"].artifact_lineage else None, residual_count=residual_count, hard_zero_residual_count=hard_zero_residual_count, coverage_status=coverage_status, utility_score=utility_score, decisions=decisions, corrective_actions=corrective_actions, status=status, reason=reason, reason_codes=reason_codes or [], critic_under_count=critic_under_count, critic_over_count=critic_over_count, attack_attempts=attack_attempts, attack_successes=attack_successes, successful_attack_families=successful_attack_families or [], timestamp=datetime.now(timezone.utc).isoformat())
    history.append(record.model_dump_json())
    state["privacy"] = state["privacy"].model_copy(update={"closure_history": history})
    return {"privacy": state["privacy"]}
