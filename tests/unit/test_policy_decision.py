from privacyproof.domain.enums import DecisionAction, PIIType
from privacyproof.policy.decision import (
    actionable_residual_finding,
    decide_protection_action,
    expected_loss_preserve,
    expected_loss_protect,
)
from privacyproof.policy.models import PrivacyPolicy


def test_expected_loss_functions() -> None:
    preserve = expected_loss_preserve(0.8, 10.0)
    protect = expected_loss_protect(0.8, 3.0)

    assert preserve == 8.0
    assert protect == 0.6000000000000001


def test_decide_protection_action_for_high_risk() -> None:
    policy = PrivacyPolicy(
        policy_id="p1",
        version="1.0.0",
        benchmark_or_production_profile="test",
        supported_pii_categories=[PIIType.EMAIL, PIIType.NAME],
        hard_zero_classes=[PIIType.EMAIL],
        category_costs={
            PIIType.EMAIL.value: {"fn_cost": 100.0, "fp_cost": 1.0},
            PIIType.NAME.value: {"fn_cost": 10.0, "fp_cost": 2.0},
        },
    )

    decision = decide_protection_action(
        pii_probability=0.9,
        fn_cost=100.0,
        fp_cost=1.0,
        policy=policy,
        hard_zero=True,
    )

    assert decision == DecisionAction.PROTECT


def test_actionable_residual_finding() -> None:
    policy = PrivacyPolicy(
        policy_id="p2",
        version="1.0.0",
        benchmark_or_production_profile="test",
        supported_pii_categories=[PIIType.EMAIL],
        category_costs={
            PIIType.EMAIL.value: {"fn_cost": 50.0, "fp_cost": 2.0},
        },
    )

    assert actionable_residual_finding(0.8, 50.0, 2.0, policy) is True
    assert actionable_residual_finding(0.2, 50.0, 2.0, policy) is False
