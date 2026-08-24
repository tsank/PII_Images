from privacyproof.critic.evaluator import evaluate_critic
from privacyproof.domain.models import BlindVerificationFinding, CoverageVerificationFinding, UtilityFinding, RedactionAction
from privacyproof.benchmark.models import GroundTruthUtilityField


def test_critic_reports_under_and_over_redaction_separately() -> None:
    result = evaluate_critic(
        [BlindVerificationFinding(id="b1", verifier_name="blind", verifier_family="test", residual_risk=1.0, confidence=0.9, finding_type="EMAIL")],
        [CoverageVerificationFinding(id="c1", original_finding_id="f1", coverage_status="MISSING_ACTION")],
        [UtilityFinding(id="u1", metric_name="required_field_recoverability", value=0.0, threshold=1.0, pass_fail=False, field_impacted="total_amount")],
        [RedactionAction(id="a1", action_type="mask_region", bbox=(1, 1, 10, 10))],
        [GroundTruthUtilityField(field_name="total_amount", expected_value="$10", weight=1.0)],
    )

    assert result.under_redaction_count == 2
    assert result.over_redaction_count == 1
    assert {finding.under_redaction_or_over_redaction for finding in result.findings} == {"under_redaction", "over_redaction"}
