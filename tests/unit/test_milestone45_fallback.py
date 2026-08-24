from pathlib import Path

from privacyproof.evaluation.milestone45 import run_milestone45
from privacyproof.multimodal.discovery import VLMDiscovery
from privacyproof.multimodal.models import VLMDiscoveryResponse


class EmptyProvider:
    provider_name = "mock"
    model = "mock-vlm"

    def discover_structured(self, image_path: Path, prompt: str) -> VLMDiscoveryResponse:
        return VLMDiscoveryResponse(findings=[])


class FailingProvider:
    provider_name = "mock"
    model = "mock-vlm"

    def discover_structured(self, image_path: Path, prompt: str) -> VLMDiscoveryResponse:
        raise TimeoutError("synthetic provider timeout")


def test_empty_vlm_keeps_d0_input_for_d2(tmp_path: Path) -> None:
    report = run_milestone45(Path("data/benchmark_v1"), tmp_path / "report.json", VLMDiscovery(EmptyProvider(), tmp_path / "cache"))

    assert report.tier2.d1_vlm_only.status == "available"
    assert report.tier2.d1_vlm_only.metrics is not None
    assert report.tier2.d2_fused_cost_aware.input_finding_count == report.tier2.d0_deterministic.input_finding_count
    assert report.tier2.d2_fused_cost_aware.fallback_to_d0 is False


def test_provider_error_keeps_d0_input_and_omits_d1_metrics(tmp_path: Path) -> None:
    report = run_milestone45(Path("data/benchmark_v1"), tmp_path / "report.json", VLMDiscovery(FailingProvider(), tmp_path / "cache"))

    assert report.tier2.d1_vlm_only.status == "provider_error"
    assert report.tier2.d1_vlm_only.metrics is None
    assert report.tier2.d2_fused_cost_aware.fallback_to_d0 is True
    assert report.tier2.d2_fused_cost_aware.input_finding_count == report.tier2.d0_deterministic.input_finding_count
    assert report.tier2.d2_fused_cost_aware.metrics is not None
