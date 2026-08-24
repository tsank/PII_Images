from __future__ import annotations

from dataclasses import dataclass
from time import perf_counter

from privacyproof.calibration.models import ProbabilityEstimate
from privacyproof.domain.enums import DecisionAction
from privacyproof.domain.models import FusedPIIEvidence, RedactionDecision
from privacyproof.policy.decision import expected_loss_preserve, expected_loss_protect, protection_threshold
from privacyproof.policy.models import PrivacyPolicy
from .actionable import is_actionable


@dataclass(frozen=True)
class DecisionResult:
    decision: RedactionDecision
    latency_ms: float


def _category_costs(evidence: FusedPIIEvidence, policy: PrivacyPolicy) -> tuple[float, float]:
    category = evidence.findings[0].category
    costs = policy.get_category_costs(category)
    return costs["fn_cost"], costs["fp_cost"]


def decide_fused(evidence: FusedPIIEvidence, estimate: ProbabilityEstimate, policy: PrivacyPolicy) -> DecisionResult:
    started = perf_counter()
    fn_cost, fp_cost = _category_costs(evidence, policy)
    probability = estimate.probability
    lower, upper = policy.review_band()
    hard_zero = policy.is_hard_zero(evidence.findings[0].category) and probability >= 0.5
    preserve_loss = expected_loss_preserve(probability, fn_cost)
    protect_loss = expected_loss_protect(probability, fp_cost)
    threshold = protection_threshold(fp_cost, fn_cost)
    if hard_zero:
        action = DecisionAction.PROTECT
        rationale = "hard-zero policy class with credible evidence"
    elif lower <= probability <= upper:
        action = DecisionAction.REVIEW
        rationale = "probability is inside the configured review band"
    elif preserve_loss > protect_loss:
        action = DecisionAction.PROTECT
        rationale = "expected privacy loss exceeds expected utility loss"
    else:
        action = DecisionAction.PRESERVE
        rationale = "expected utility loss is at least expected privacy loss"
    decision = RedactionDecision(
        id=f"decision_{evidence.evidence_id}",
        finding_id=evidence.evidence_id,
        action=action,
        decision_threshold=threshold,
        expected_loss_preserve=preserve_loss,
        expected_loss_protect=protect_loss,
        decision_margin=abs(preserve_loss - protect_loss),
        rationale=rationale,
        escalation_required=action == DecisionAction.REVIEW,
        precedence=1 if hard_zero else 0,
        pii_probability=probability,
        fn_cost=fn_cost,
        fp_cost=fp_cost,
        review_band_lower=lower,
        review_band_upper=upper,
        hard_zero_flag=hard_zero,
        detector_families=evidence.detector_families,
        evidence_dependency_summary=evidence.dependency_summary,
        probability_mode=estimate.mode.value,
        confidence=max((finding.confidence for finding in evidence.findings), default=0.0),
    )
    return DecisionResult(decision=decision, latency_ms=(perf_counter() - started) * 1000)


def decide_naive(evidence: FusedPIIEvidence, estimate: ProbabilityEstimate, threshold: float = 0.5) -> DecisionResult:
    started = perf_counter()
    action = DecisionAction.PROTECT if estimate.probability >= threshold else DecisionAction.PRESERVE
    decision = RedactionDecision(
        id=f"naive_{evidence.evidence_id}",
        finding_id=evidence.evidence_id,
        action=action,
        decision_threshold=threshold,
        expected_loss_preserve=0.0,
        expected_loss_protect=0.0,
        rationale="fixed threshold after deduplicating evidence",
        pii_probability=estimate.probability,
        detector_families=evidence.detector_families,
        evidence_dependency_summary=evidence.dependency_summary,
        probability_mode=estimate.mode.value,
        confidence=max((finding.confidence for finding in evidence.findings), default=0.0),
    )
    return DecisionResult(decision=decision, latency_ms=(perf_counter() - started) * 1000)


def decide_single_finding(finding, policy: PrivacyPolicy) -> DecisionResult:
    from privacyproof.fusion.fusion import fuse_findings
    from privacyproof.calibration.probability import estimate_probability
    evidence = fuse_findings([finding]).groups[0]
    return decide_fused(evidence, estimate_probability(evidence), policy)
