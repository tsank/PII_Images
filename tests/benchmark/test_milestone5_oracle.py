from pathlib import Path

from privacyproof.evaluation.milestone5 import run_milestone5


def test_oracle_and_pipeline_results_are_separate(tmp_path: Path) -> None:
    report = run_milestone5(Path("data/benchmark_v1"), tmp_path / "milestone5.json")

    assert report.S0_oracle["TIER2_CONTROLLED_ADVERSARIAL"].cases_processed == 20
    assert report.S0_oracle["TIER2_CONTROLLED_ADVERSARIAL"].planned_actions > 0
    assert report.S0_oracle["TIER2_CONTROLLED_ADVERSARIAL"].artifact_versions_created == 20
    assert report.S1_current_pipeline["TIER2_CONTROLLED_ADVERSARIAL"].cases_processed == 20
    assert (tmp_path / "milestone5.json").exists()
