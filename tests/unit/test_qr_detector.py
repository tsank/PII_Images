from pathlib import Path

from privacyproof.benchmark.generator import generate_controlled_benchmark
from privacyproof.detection.base import DetectionInput
from privacyproof.detection.qr import QRDetector
from privacyproof.domain.enums import PIIType


def test_controlled_qr_payload_decodes_exactly(tmp_path: Path) -> None:
    cases = generate_controlled_benchmark(tmp_path / "benchmark", seed=42, cases=5)
    case = next(case for case in cases if any(f.category == PIIType.QR_CODE for f in case.expected_pii))
    expected = next(f.encoded_payload for f in case.expected_pii if f.category == PIIType.QR_CODE)
    findings = QRDetector().detect(DetectionInput(tmp_path / "benchmark" / case.image_ref))

    assert len(findings) == 1
    assert findings[0].text_excerpt == expected
    assert findings[0].category == PIIType.QR_CODE
