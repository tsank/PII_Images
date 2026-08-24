from privacyproof.calibration.models import ProbabilityEstimate
from privacyproof.config.benchmark_v1 import BENCHMARK_V1_POLICY
from privacyproof.decisioning.engine import decide_fused
from privacyproof.domain.enums import DecisionAction, FindingSource, PIIType
from privacyproof.domain.models import FusedPIIEvidence, PIIFinding


def _evidence(category: PIIType = PIIType.CONTEXTUAL_IDENTIFIER) -> FusedPIIEvidence:
    return FusedPIIEvidence(evidence_id="e1", findings=[PIIFinding(id="f1", category=category, confidence=0.8, source=FindingSource.CONTEXTUAL_REASONING, detector_name="context")], detector_families=["context"])


def test_review_is_genuine_abstention() -> None:
    result = decide_fused(_evidence(), ProbabilityEstimate(probability=0.5, method="test"), BENCHMARK_V1_POLICY)
    assert result.decision.action == DecisionAction.REVIEW
    assert result.decision.escalation_required


def test_hard_zero_policy_forces_protect() -> None:
    result = decide_fused(_evidence(PIIType.EMAIL), ProbabilityEstimate(probability=0.55, method="test"), BENCHMARK_V1_POLICY)
    assert result.decision.action == DecisionAction.PROTECT
    assert result.decision.hard_zero_flag


def test_low_probability_context_is_preserved() -> None:
    policy = BENCHMARK_V1_POLICY.model_copy(deep=True)
    policy.category_costs[PIIType.CONTEXTUAL_IDENTIFIER.value] = {"fn_cost": 5.0, "fp_cost": 20.0}
    result = decide_fused(_evidence(), ProbabilityEstimate(probability=0.1, method="test"), policy)
    assert result.decision.action == DecisionAction.PRESERVE
