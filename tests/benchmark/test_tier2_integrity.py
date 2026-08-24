from pathlib import Path

from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkTier


def test_generated_tier2_benchmark_passes_integrity_validation() -> None:
    loader = BenchmarkLoader(Path("data/benchmark_v1"))
    report = loader.validate()

    assert report.valid, report.issues
    assert len(loader.load_by_tier(BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL)) == 20
