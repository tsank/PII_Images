from privacyproof.detection.base import OCRObservation, DetectionInput
from privacyproof.detection.patterns import PatternDetector
from privacyproof.domain.enums import PIIType


def test_pattern_detector_finds_supported_pii() -> None:
    findings = PatternDetector().detect(DetectionInput(
        image_path="invoice.png",
        ocr_observations=[OCRObservation("mail avery@example.com 555-0101 EMP-TEST-42-003 4111 1111 1111 1111", 0.9)],
    ))
    assert {finding.category for finding in findings} >= {PIIType.EMAIL, PIIType.PHONE, PIIType.EMPLOYEE_ID, PIIType.FINANCIAL_IDENTIFIER}
    assert all(finding.source.value == "REGEX" for finding in findings)


def test_pattern_detector_ignores_malformed_and_generic_business_numbers() -> None:
    findings = PatternDetector().detect_text("invoice 12345 and malformed @example.com")
    assert findings == []


def test_split_email_uses_union_bbox() -> None:
    findings = PatternDetector().detect(DetectionInput(
        image_path="invoice.png",
        ocr_observations=[OCRObservation("avery.chen", 0.9, (10, 20, 70, 10)), OCRObservation("@example.com", 0.9, (85, 20, 100, 10))],
    ))
    email = next(finding for finding in findings if finding.category == PIIType.EMAIL)
    assert email.bbox == (10, 20, 185, 30)


def test_spaced_phone_retains_token_bbox() -> None:
    findings = PatternDetector().detect(DetectionInput(
        image_path="invoice.png",
        ocr_observations=[OCRObservation("555 0101", 0.9, (10, 20, 70, 10))],
    ))
    phone = next(finding for finding in findings if finding.category == PIIType.PHONE)
    assert phone.bbox == (10, 20, 80, 30)


def test_duplicate_multipass_ocr_observations_collapse_by_geometry() -> None:
    findings = PatternDetector().detect(DetectionInput(
        image_path="invoice.png",
        ocr_observations=[
            OCRObservation("avery@example.com", 0.9, (10, 20, 120, 10), engine="tesseract@1x"),
            OCRObservation("avery@example.com", 0.8, (10, 20, 120, 10), engine="tesseract@2x"),
        ],
    ))
    assert len([finding for finding in findings if finding.category == PIIType.EMAIL]) == 1
