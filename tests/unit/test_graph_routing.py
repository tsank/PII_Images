from privacyproof.domain.enums import ClosureStatus, DecisionAction
from privacyproof.domain.models import PrivacyState, RedactionDecision
from privacyproof.graph.routing import route_after_closure, route_after_policy


def test_policy_routes_review_before_protect() -> None:
    privacy = PrivacyState(image_id="image", decision_records=[RedactionDecision(id="p", finding_id="p", action=DecisionAction.PROTECT), RedactionDecision(id="r", finding_id="r", action=DecisionAction.REVIEW)])
    assert route_after_policy({"privacy": privacy, "review_iterations": 0}) == "review"


def test_policy_routes_protect_and_preserve() -> None:
    protected = PrivacyState(image_id="image", decision_records=[RedactionDecision(id="p", finding_id="p", action=DecisionAction.PROTECT)])
    preserved = PrivacyState(image_id="image", decision_records=[RedactionDecision(id="p", finding_id="p", action=DecisionAction.PRESERVE)])
    assert route_after_policy({"privacy": protected}) == "protect"
    assert route_after_policy({"privacy": preserved}) == "preserve"


def test_closure_blocks_at_loop_budget() -> None:
    privacy = PrivacyState(image_id="image", closure_status=ClosureStatus.BLOCKED, loop_count=3, max_loop_count=3)
    assert route_after_closure({"privacy": privacy}) == "end"
