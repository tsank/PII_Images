from pathlib import Path

from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkTier


def test_benchmark_v1_has_twenty_valid_controlled_cases() -> None:
    loader = BenchmarkLoader(Path("data/benchmark_v1"))
    report = loader.validate()

    assert report.valid, report.issues
    assert report.case_count == 41
    assert len(loader.load_by_tier(BenchmarkTier.TIER1_CLEAN)) == 20
