from pathlib import Path

from privacyproof.evaluation.baseline import BaselineReport, run_baseline


def test_deterministic_baseline_processes_all_controlled_cases(tmp_path: Path) -> None:
    report = run_baseline(Path("data/benchmark_v1"), tmp_path / "baseline.json")

    assert isinstance(report, BaselineReport)
    assert report.number_of_cases == 20
    assert len(report.per_case_results) == 20
    assert report.latency_by_detector
    assert report.hard_zero_misses
    assert (tmp_path / "baseline.json").exists()
