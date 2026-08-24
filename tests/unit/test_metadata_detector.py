from pathlib import Path

from privacyproof.detection.base import DetectionInput
from privacyproof.detection.metadata import MetadataDetector
from privacyproof.domain.enums import PIIType


def test_metadata_detector_finds_synthetic_leakage() -> None:
    findings = MetadataDetector().detect(DetectionInput(
        image_path=Path("invoice.png"),
        metadata={"GPSCoordinates": "37.7749,-122.4194", "Author": "Synthetic Person", "ColorSpace": "RGB"},
    ))
    assert {finding.category for finding in findings} == {PIIType.EXIF_GPS, PIIType.DOCUMENT_METADATA}
    assert {finding.metadata_key for finding in findings} == {"GPSCoordinates", "Author"}


def test_metadata_detector_ignores_non_sensitive_metadata() -> None:
    assert MetadataDetector().detect(DetectionInput(Path("invoice.png"), metadata={"ColorSpace": "RGB"})) == []
