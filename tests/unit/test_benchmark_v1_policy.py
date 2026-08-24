from privacyproof.config.benchmark_v1 import BENCHMARK_V1_POLICY
from privacyproof.domain.enums import PIIType
from privacyproof.policy.decision import decide_protection_action


def test_benchmark_v1_policy_loads() -> None:
    policy = BENCHMARK_V1_POLICY

    assert policy.policy_id == "benchmark_v1"
    assert PIIType.EMAIL in policy.supported_pii_categories
    assert policy.is_hard_zero(PIIType.EMAIL)
    assert policy.review_band() == (0.4, 0.6)


def test_benchmark_v1_decision_protects_hard_zero() -> None:
    decision = decide_protection_action(
        pii_probability=0.95,
        fn_cost=100.0,
        fp_cost=1.0,
        policy=BENCHMARK_V1_POLICY,
        hard_zero=True,
    )

    assert decision.name == "PROTECT"
