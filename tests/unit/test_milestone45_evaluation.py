from pathlib import Path

from privacyproof.evaluation.milestone45 import run_milestone45, run_tier3_qualitative
from privacyproof.multimodal.discovery import VLMDiscovery
from privacyproof.multimodal.models import VLMDiscoveryResponse


class EmptyProvider:
    provider_name = "mock"
    model = "mock-vlm"

    def discover_structured(self, image_path: Path, prompt: str) -> VLMDiscoveryResponse:
        return VLMDiscoveryResponse(findings=[])


def test_d0_d1_d2_are_separate_and_tier3_is_qualitative(tmp_path: Path) -> None:
    discoverer = VLMDiscovery(EmptyProvider(), tmp_path / "cache")
    report = run_milestone45(Path("data/benchmark_v1"), tmp_path / "report.json", discoverer)
    qualitative = run_tier3_qualitative(Path("data/benchmark_v1"), discoverer)

    assert report.tier2.number_of_cases == 20
    assert report.tier2.d0_deterministic.metrics.true_positive >= 0
    assert report.tier2.d1_vlm_only.metrics.true_positive == 0
    assert report.tier2.d2_fused_cost_aware.metrics.true_positive == report.tier2.d0_deterministic.metrics.true_positive
    assert report.benchmark_tiers == ["TIER2_CONTROLLED_ADVERSARIAL"]
    assert qualitative and qualitative[0].status == "available"
