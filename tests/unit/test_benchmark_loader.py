from pathlib import Path

from privacyproof.benchmark.generator import generate_controlled_benchmark
from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkSet, BenchmarkTier
from privacyproof.domain.enums import PIIType


def test_loader_loads_and_filters_cases(tmp_path: Path) -> None:
    root = tmp_path / "benchmark"
    generate_controlled_benchmark(root, seed=42, cases=20)
    loader = BenchmarkLoader(root)

    all_cases = loader.load_all()
    qr_cases = loader.filter_by_pii_category(PIIType.QR_CODE.value)
    handwriting_cases = loader.filter_by_challenge_tag("HANDWRITING")

    assert len(all_cases) == 20
    assert len(loader.load_by_set(BenchmarkSet.CONTROLLED)) == 20
    assert len(loader.load_by_tier(BenchmarkTier.TIER1_CLEAN)) == 20
    assert loader.load_by_tier(BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL) == []
    assert loader.load_by_id(all_cases[0].case_id).case_id == all_cases[0].case_id
    assert qr_cases
    assert handwriting_cases
    assert loader.filter_by_task_profile("expense_claim_verification") == all_cases
    assert loader.validate().valid
