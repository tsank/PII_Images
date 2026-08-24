from pathlib import Path

from privacyproof.domain.enums import FindingSource, PIIType
from privacyproof.multimodal.discovery import VLMDiscovery
from privacyproof.multimodal.models import VLMDiscoveryResponse


class MockProvider:
    provider_name = "mock"
    model = "mock-vlm"
    calls = 0

    def discover_structured(self, image_path: Path, prompt: str) -> VLMDiscoveryResponse:
        self.calls += 1
        return VLMDiscoveryResponse(findings=[{"category": "NAME", "visible_value": "Synthetic Person", "confidence": 0.72, "source_channel": "badge", "bbox": [10, 20, 60, 40]}])


def test_vlm_finding_uses_existing_contract_and_cache(tmp_path: Path) -> None:
    image = tmp_path / "image.png"
    image.write_bytes(b"synthetic image bytes")
    provider = MockProvider()
    discoverer = VLMDiscovery(provider, tmp_path / "cache")

    first, first_meta = discoverer.discover(image)
    second, second_meta = discoverer.discover(image)

    assert provider.calls == 1
    assert first[0].category == PIIType.NAME
    assert first[0].source == FindingSource.VLM
    assert first[0].detector_name == "multimodal_vlm:mock-vlm"
    assert first[0].confidence == 0.72
    assert first[0].pii_probability == 0.0
    assert first_meta.cache_hit is False
    assert second_meta.cache_hit is True
    assert second_meta.request_count == 0
    assert second[0].text_excerpt == "Synthetic Person"
    assert first[0].bbox == (10.0, 20.0, 60.0, 40.0)


def test_discovery_and_verification_use_separate_structured_prompts(tmp_path: Path) -> None:
    image = tmp_path / "image.png"
    image.write_bytes(b"synthetic image bytes")
    provider = MockProvider()
    discoverer = VLMDiscovery(provider, tmp_path / "cache")

    discoverer.discover(image, force_refresh=True)
    discoverer.verify(image)

    assert provider.calls == 2
