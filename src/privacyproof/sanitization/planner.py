from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from privacyproof.domain.enums import DecisionAction
from privacyproof.domain.models import RedactionAction, RedactionDecision
from .actions import action_for_finding


class RedactionPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actions: list[RedactionAction] = Field(default_factory=list)
    unresolved_review_ids: list[str] = Field(default_factory=list)
    skipped_preserve_ids: list[str] = Field(default_factory=list)
    precedence_notes: list[str] = Field(default_factory=list)
    decision_ids: list[str] = Field(default_factory=list)
    unplannable_protect_ids: list[str] = Field(default_factory=list)


def build_redaction_plan(decisions: list[RedactionDecision], findings_by_id: dict[str, object]) -> RedactionPlan:
    actions: list[RedactionAction] = []
    unresolved: list[str] = []
    preserved: list[str] = []
    notes: list[str] = []
    unplannable: list[str] = []
    for decision in decisions:
        finding = findings_by_id.get(decision.finding_id)
        if decision.action == DecisionAction.REVIEW:
            unresolved.append(decision.finding_id)
            continue
        if decision.action == DecisionAction.PRESERVE:
            preserved.append(decision.finding_id)
            continue
        if finding is None:
            notes.append(f"missing finding for decision {decision.id or decision.finding_id}")
            continue
        action = (decision.required_actions or [action_for_finding(finding, decision)])[0]
        if action.action_type in {"mask_region", "mask_face", "mask_signature", "neutralize_code"} and action.bbox is None:
            unplannable.append(decision.finding_id)
            notes.append(f"PROTECT_UNLOCALIZED:{decision.finding_id}")
            continue
        actions.extend(decision.required_actions or [action])
    # Full code neutralization takes precedence over any inner text mask.
    code_regions = [action.bbox for action in actions if action.action_type == "neutralize_code" and action.bbox]
    filtered: list[RedactionAction] = []
    for action in actions:
        if action.action_type != "neutralize_code" and action.bbox and any(_contains(region, action.bbox) for region in code_regions):
            notes.append(f"suppressed {action.id} inside full code neutralization")
            continue
        filtered.append(action)
    return RedactionPlan(actions=filtered, unresolved_review_ids=unresolved, skipped_preserve_ids=preserved, precedence_notes=notes, decision_ids=[decision.id or decision.finding_id for decision in decisions if decision.action == DecisionAction.PROTECT], unplannable_protect_ids=unplannable)


def _contains(outer, inner) -> bool:
    return outer[0] <= inner[0] and outer[1] <= inner[1] and outer[2] >= inner[2] and outer[3] >= inner[3]
