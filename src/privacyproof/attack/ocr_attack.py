from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageEnhance, ImageFilter, ImageOps

from privacyproof.detection.base import DetectionInput, OCRObservation
from privacyproof.detection.ocr import OCRAdapter
from privacyproof.detection.patterns import PatternDetector
from privacyproof.domain.models import AttackFinding
from .base import AttackInput


class OCRPrivacyAttack:
    attack_family = "ocr_recovery"
    attack_name = "alternate_ocr_preprocessing"

    def attack(self, input_data: AttackInput) -> list[AttackFinding]:
        image = Image.open(input_data.artifact_path).convert("L")
        variants = {"grayscale": image, "contrast": ImageEnhance.Contrast(image).enhance(2.0), "sharpen": image.filter(ImageFilter.SHARPEN), "threshold": image.point(lambda pixel: 255 if pixel > 160 else 0)}
        findings: list[AttackFinding] = []
        detector = PatternDetector()
        for variant, image_variant in variants.items():
            observations = self._observe(image_variant)
            for finding in detector.detect(DetectionInput(input_data.artifact_path, ocr_observations=observations)):
                findings.append(AttackFinding(id=f"attack:ocr:{variant}:{finding.id}", attack_name=self.attack_name, attack_family=self.attack_family, success=True, recovered_signal=finding.text_excerpt or "", severity=float(finding.severity), evidence_ref=f"ocr_variant:{variant}", suggested_remediation="evaluate recovered PII through corrective policy", category=finding.category, confidence=finding.confidence, attack_variant=variant))
        return findings

    @staticmethod
    def _observe(image: Image.Image) -> list[OCRObservation]:
        import pytesseract
        from pytesseract import Output
        data = pytesseract.image_to_data(image, output_type=Output.DICT)
        result: list[OCRObservation] = []
        for index, text in enumerate(data["text"]):
            if text.strip():
                result.append(OCRObservation(text.strip(), max(0.0, float(data["conf"][index]) / 100.0), (int(data["left"][index]), int(data["top"][index]), int(data["width"][index]), int(data["height"][index])), engine="tesseract-attack"))
        return result
