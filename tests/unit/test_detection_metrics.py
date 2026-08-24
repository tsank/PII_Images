from privacyproof.benchmark.models import GroundTruthPII, SourceChannel
from privacyproof.domain.enums import PIIType
from privacyproof.domain.models import PIIFinding
from privacyproof.evaluation.metrics import evaluate_case, summarize_evaluations


def test_metrics_report_tp_fp_fn_and_hard_zero_misses() -> None:
    truth = [
        GroundTruthPII(ground_truth_id="email", category=PIIType.EMAIL, value="a@example.com", source_channel=SourceChannel.PRINTED_TEXT, hard_zero_expected=True),
        GroundTruthPII(ground_truth_id="phone", category=PIIType.PHONE, value="555-0101", source_channel=SourceChannel.PRINTED_TEXT, hard_zero_expected=True),
    ]
    findings = [PIIFinding(id="email", category=PIIType.EMAIL, text_excerpt="a@example.com")]
    evaluation = evaluate_case("case", findings, truth)
    overall, per_category, hard_zero = summarize_evaluations([evaluation])

    assert (overall.true_positive, overall.false_positive, overall.false_negative) == (1, 0, 1)
    assert per_category["PHONE"].recall == 0.0
    assert hard_zero == {"PHONE": 1}


def test_zero_denominator_ratios_are_none() -> None:
    overall, _, _ = summarize_evaluations([])
    assert overall.precision is None
    assert overall.recall is None
