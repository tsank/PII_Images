from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageEnhance, ImageOps

from .base import DetectionInput, Detector, OCRObservation


class OCRAdapter:
    name = "tesseract"
    family = "ocr"
    version = "1"

    def __init__(self, language: str = "eng"):
        self.language = language

    def observe(self, image_path: Path) -> list[OCRObservation]:
        try:
            import pytesseract
            from pytesseract import Output
        except ImportError as exc:
            raise RuntimeError("pytesseract is required for local OCR") from exc

        observations: list[OCRObservation] = []
        source = Image.open(image_path).convert("RGB")
        for scale in (1.0, 1.5, 2.0):
            image = source if scale == 1.0 else source.resize((int(source.width * scale), int(source.height * scale)))
            if scale == 2.0:
                image = ImageEnhance.Contrast(image).enhance(1.35)
            variants = [(f"{scale:g}x", image)]
            if scale == 2.0:
                grayscale = ImageOps.grayscale(image)
                variants.extend((("grayscale", grayscale), ("threshold", grayscale.point(lambda pixel: 255 if pixel > 170 else 0))))
            for variant_name, variant in variants:
                data = pytesseract.image_to_data(variant, lang=self.language, output_type=Output.DICT)
                for index, raw_text in enumerate(data["text"]):
                    text = raw_text.strip()
                    try:
                        confidence = max(0.0, min(1.0, float(data["conf"][index]) / 100.0))
                    except (TypeError, ValueError):
                        confidence = 0.0
                    if not text:
                        continue
                    observations.append(OCRObservation(text=text, confidence=confidence, bbox=(int(data["left"][index] / scale), int(data["top"][index] / scale), int(data["width"][index] / scale), int(data["height"][index] / scale)), page=0, engine=f"{self.name}@{variant_name}"))
        unique: dict[tuple[str, tuple[int, int, int, int] | None], OCRObservation] = {}
        for observation in observations:
            key = (observation.text.casefold(), observation.bbox)
            if key not in unique or observation.confidence > unique[key].confidence:
                unique[key] = observation
        observations = list(unique.values())
        return observations


class OCRDetector:
    """Observation-only OCR adapter; PII classification belongs to PatternDetector."""

    name = OCRAdapter.name
    family = OCRAdapter.family
    version = OCRAdapter.version

    def __init__(self, adapter: OCRAdapter | None = None):
        self.adapter = adapter or OCRAdapter()

    def observe(self, input_data: DetectionInput) -> list[OCRObservation]:
        return self.adapter.observe(input_data.image_path)

    def detect(self, input_data: DetectionInput):
        return []
