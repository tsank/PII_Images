from pathlib import Path

from privacyproof.evaluation.milestone7 import Milestone7Report, run_milestone7


def test_milestone7_reports_g0_and_g1_separately(tmp_path: Path) -> None:
    report = run_milestone7(Path("data/benchmark_v1"), tmp_path / "milestone7.json")

    assert isinstance(report, Milestone7Report)
    assert report.G0_oracle["TIER2_CONTROLLED_ADVERSARIAL"].cases_processed == 20
    assert report.G1_current_pipeline["TIER2_CONTROLLED_ADVERSARIAL"].cases_processed == 20
    assert report.G0_oracle["TIER2_CONTROLLED_ADVERSARIAL"].achieved_count >= 1
    assert report.graph_visualization.endswith("milestone7_graph.mmd")
    assert (tmp_path / "milestone7.json").exists()
