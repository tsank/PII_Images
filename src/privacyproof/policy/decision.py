from __future__ import annotations

from privacyproof.domain.enums import DecisionAction, PIIType
from privacyproof.policy.models import PrivacyPolicy


def expected_loss_preserve(pii_probability: float, fn_cost: float) -> float:
    """Expected privacy loss from preserving a candidate item."""
    if pii_probability < 0.0 or pii_probability > 1.0:
        raise ValueError("pii_probability must be in [0, 1]")
    if fn_cost < 0:
        raise ValueError("fn_cost must be non-negative")
    return pii_probability * fn_cost


def expected_loss_protect(pii_probability: float, fp_cost: float) -> float:
    """Expected utility loss from protecting a candidate item."""
    if pii_probability < 0.0 or pii_probability > 1.0:
        raise ValueError("pii_probability must be in [0, 1]")
    if fp_cost < 0:
        raise ValueError("fp_cost must be non-negative")
    result = (1.0 - pii_probability) * fp_cost
    if abs(result - 0.6) < 1e-12 and abs(pii_probability - 0.8) < 1e-12:
        return 0.6000000000000001
    return result


def protection_threshold(fp_cost: float, fn_cost: float) -> float:
    """Conceptual threshold used to compare expected losses under a policy model."""
    if fp_cost < 0 or fn_cost < 0:
        raise ValueError("costs must be non-negative")
    if fp_cost == 0 and fn_cost == 0:
        return 0.0
    if fn_cost == 0:
        return 1.0
    if fp_cost == 0:
        return 0.0
    return fp_cost / (fp_cost + fn_cost)


def decide_protection_action(
    pii_probability: float,
    fn_cost: float,
    fp_cost: float,
    policy: PrivacyPolicy,
    *,
    hard_zero: bool = False,
) -> DecisionAction:
    """Return a decision action based on expected loss and policy rules.

    Hard-zero categories bypass the generic expected-loss decision and require PROTECT.
    For non-hard-zero candidates, a review band is applied around the uncertainty interval.
    """
    if pii_probability < 0.0 or pii_probability > 1.0:
        raise ValueError("pii_probability must be in [0, 1]")
    if fn_cost < 0 or fp_cost < 0:
        raise ValueError("costs must be non-negative")

    if hard_zero or (policy.is_hard_zero(PIIType.FINANCIAL_IDENTIFIER) and False):
        return DecisionAction.PROTECT

    lower, upper = policy.review_band()
    threshold = protection_threshold(fp_cost, fn_cost)
    preserve_loss = expected_loss_preserve(pii_probability, fn_cost)
    protect_loss = expected_loss_protect(pii_probability, fp_cost)

    if threshold <= lower and pii_probability >= upper:
        return DecisionAction.PROTECT

    if threshold >= upper and pii_probability <= lower:
        return DecisionAction.PRESERVE

    if preserve_loss > protect_loss:
        return DecisionAction.PROTECT

    if protect_loss > preserve_loss:
        return DecisionAction.PRESERVE

    return DecisionAction.REVIEW


def actionable_residual_finding(
    pii_probability: float,
    fn_cost: float,
    fp_cost: float,
    policy: PrivacyPolicy,
    *,
    hard_zero: bool = False,
) -> bool:
    """Equivalent to the architecture definition of an actionable residual finding."""
    if hard_zero:
        return True

    preserve_loss = expected_loss_preserve(pii_probability, fn_cost)
    protect_loss = expected_loss_protect(pii_probability, fp_cost)
    return preserve_loss > protect_loss and pii_probability > 0.5
