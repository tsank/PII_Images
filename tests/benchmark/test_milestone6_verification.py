from pathlib import Path

from privacyproof.evaluation.milestone6 import Milestone6Report, run_milestone6


def test_milestone6_reports_v0_and_v1_separately(tmp_path: Path) -> None:
    report = run_milestone6(Path("data/benchmark_v1"), tmp_path / "milestone6.json")

    assert isinstance(report, Milestone6Report)
    assert report.V0_oracle_sanitization["TIER2_CONTROLLED_ADVERSARIAL"].cases_processed == 20
    assert report.V1_current_pipeline_sanitization["TIER2_CONTROLLED_ADVERSARIAL"].cases_processed == 20
    assert report.V0_oracle_sanitization["TIER2_CONTROLLED_ADVERSARIAL"].coverage_percentage == 1.0
    assert report.V0_oracle_sanitization["TIER2_CONTROLLED_ADVERSARIAL"].task_utility_score >= 0.0
    assert (tmp_path / "milestone6.json").exists()
