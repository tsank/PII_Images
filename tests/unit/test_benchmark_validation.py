from pathlib import Path

from privacyproof.benchmark.generator import generate_controlled_benchmark
from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkSet, GenerationMethod


def test_generated_benchmark_v1_passes_integrity_validation() -> None:
    root = Path("data/benchmark_v1")
    report = BenchmarkLoader(root).validate()

    assert report.valid, report.issues
    assert report.case_count == 41


def test_validation_reports_missing_controlled_requirements(tmp_path: Path) -> None:
    cases = generate_controlled_benchmark(tmp_path / "benchmark", seed=42, cases=1)
    case = cases[0].model_copy(update={"random_seed": None, "expected_utility_fields": []})

    report = __import__("privacyproof.benchmark.validation", fromlist=["validate_cases"]).validate_cases([case], tmp_path / "benchmark")

    assert not report.valid
    assert {issue.code for issue in report.issues} >= {"missing_random_seed", "missing_utility"}
