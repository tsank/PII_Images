from pathlib import Path

from privacyproof.evaluation.milestone4 import Milestone4Report, run_milestone4


def test_milestone4_keeps_tier_metrics_separate(tmp_path: Path) -> None:
    report = run_milestone4(Path("data/benchmark_v1"), tmp_path / "milestone4.json")

    assert isinstance(report, Milestone4Report)
    assert set(report.per_tier) == {"TIER1_CLEAN", "TIER2_CONTROLLED_ADVERSARIAL"}
    assert report.empirical_calibration_performed is False
    assert report.per_tier["TIER2_CONTROLLED_ADVERSARIAL"].approaches["cost_aware_fusion"].metrics.review_count >= 0
    assert report.cost_sensitivity["privacy_heavy"]["actions"] != report.cost_sensitivity["utility_heavy"]["actions"]
    assert (tmp_path / "milestone4.json").exists()
