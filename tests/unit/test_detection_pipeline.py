from pathlib import Path

import pytest

from privacyproof.detection.base import DetectionInput, OCRObservation
from privacyproof.detection.patterns import PatternDetector
from privacyproof.detection.pipeline import DeterministicDetectionPipeline


class StubOCR:
    name = "stub_ocr"
    family = "ocr"
    version = "test"

    def observe(self, image_path: Path) -> list[OCRObservation]:
        return [OCRObservation("contact avery@example.com", 0.8)]


def test_pipeline_preserves_detector_provenance(tmp_path: Path) -> None:
    result = DeterministicDetectionPipeline(ocr_adapter=StubOCR()).run(DetectionInput(tmp_path / "image.png"))

    assert "stub_ocr" in result.observations_by_detector
    assert "deterministic_patterns" in result.findings_by_detector
    assert result.findings_by_detector["deterministic_patterns"][0].detector_name == "deterministic_patterns"
    assert result.findings_by_detector["metadata_inspector"] == []


def test_pipeline_rejects_duplicate_detector_names() -> None:
    detector = PatternDetector()
    with pytest.raises(ValueError, match="unique"):
        DeterministicDetectionPipeline(detectors=[detector, detector], ocr_adapter=StubOCR())
