import pytest
from pydantic import ValidationError

from privacyproof.benchmark.models import BenchmarkCase, BenchmarkSet, GenerationMethod, GroundTruthPII, SourceChannel
from privacyproof.domain.enums import PIIType


def test_valid_controlled_case() -> None:
    finding = GroundTruthPII(
        ground_truth_id="name_1",
        category=PIIType.NAME,
        value="Synthetic Person",
        source_channel=SourceChannel.PRINTED_TEXT,
    )
    case = BenchmarkCase(
        case_id="case_1",
        benchmark_set=BenchmarkSet.CONTROLLED,
        image_ref="controlled/images/case_1.png",
        manifest_ref="controlled/manifests/case_1.json",
        task_profile_id="expense_claim_verification",
        privacy_policy_id="benchmark_v1",
        random_seed=42,
        generation_method=GenerationMethod.PROGRAMMATIC,
        expected_pii=[finding],
        expected_utility_fields=[],
    )
    assert case.expected_pii[0].category == PIIType.NAME


def test_invalid_benchmark_set_and_category_are_rejected() -> None:
    with pytest.raises(ValidationError):
        BenchmarkCase(
            case_id="bad",
            benchmark_set="UNKNOWN",
            image_ref="x",
            manifest_ref="x",
            task_profile_id="task",
            privacy_policy_id="benchmark_v1",
            generation_method="IMPORTED",
        )

    with pytest.raises(ValidationError):
        GroundTruthPII(
            ground_truth_id="bad",
            category="NOT_A_PII_CATEGORY",
            source_channel=SourceChannel.PRINTED_TEXT,
        )
