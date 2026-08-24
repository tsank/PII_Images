from __future__ import annotations

from privacyproof.domain.models import FusedPIIEvidence
from privacyproof.policy.models import PrivacyPolicy
from privacyproof.policy.decision import expected_loss_preserve, expected_loss_protect


def is_actionable(
    evidence: FusedPIIEvidence,
    pii_probability: float,
    policy: PrivacyPolicy,
    *,
    fn_cost: float | None = None,
    fp_cost: float | None = None,
) -> bool:
    category = evidence.findings[0].category
    costs = policy.get_category_costs(category)
    false_negative_cost = costs["fn_cost"] if fn_cost is None else fn_cost
    false_positive_cost = costs["fp_cost"] if fp_cost is None else fp_cost
    hard_zero = policy.is_hard_zero(category) and pii_probability >= 0.5
    return hard_zero or expected_loss_preserve(pii_probability, false_negative_cost) > expected_loss_protect(pii_probability, false_positive_cost)
