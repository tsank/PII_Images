from pathlib import Path

from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkCase, BenchmarkSet, BenchmarkTier, GenerationMethod


def test_repository_has_tier1_and_tier2_cases() -> None:
    loader = BenchmarkLoader(Path("data/benchmark_v1"))

    assert len(loader.load_by_tier(BenchmarkTier.TIER1_CLEAN)) == 20
    assert len(loader.load_by_tier(BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL)) == 20
    assert len(loader.load_by_tier(BenchmarkTier.TIER3_CHALLENGE)) == 1


def test_tier3_approximate_manifest_is_supported(tmp_path: Path) -> None:
    image = tmp_path / "tier3.png"
    image.write_bytes(b"placeholder")
    manifest = tmp_path / "tier3.json"
    case = BenchmarkCase(
        case_id="tier3_external_001",
        tier=BenchmarkTier.TIER3_CHALLENGE,
        benchmark_set=BenchmarkSet.CHALLENGE,
        image_ref="tier3.png",
        manifest_ref="tier3.json",
        task_profile_id="expense_claim_verification",
        privacy_policy_id="benchmark_v1",
        generation_method=GenerationMethod.IMPORTED,
        challenge_tags=["CLUTTER", "BACKGROUND_TEXT"],
        ground_truth_completeness=0.5,
        notes="Imported external synthetic challenge asset; provenance pending.",
    )
    manifest.write_text(case.model_dump_json(), encoding="utf-8")
    assert case.tier == BenchmarkTier.TIER3_CHALLENGE
    assert case.ground_truth_completeness < 1.0
