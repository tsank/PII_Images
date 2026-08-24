from pathlib import Path

from privacyproof.detection.base import DetectionInput
from privacyproof.detection.filename import FilenameDetector
from privacyproof.domain.enums import PIIType


def test_filename_detector_finds_generic_identifier_tokens() -> None:
    findings = FilenameDetector().detect(DetectionInput(Path("receipt_EMP-TEST-42-003_alex@example.com.png")))
    assert {finding.category for finding in findings} == {PIIType.EMAIL, PIIType.EMPLOYEE_ID}


def test_filename_detector_ignores_benign_filename() -> None:
    assert FilenameDetector().detect(DetectionInput(Path("expense_claim.png"))) == []
