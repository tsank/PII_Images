from __future__ import annotations

from dataclasses import dataclass
from time import perf_counter

from privacyproof.domain.models import PIIFinding
from .base import DetectionInput, Detector, OCRObservation
from .face import FaceDetector
from .filename import FilenameDetector
from .metadata import MetadataDetector
from .ocr import OCRAdapter
from .patterns import PatternDetector
from .qr import QRDetector


@dataclass(frozen=True)
class DetectionResult:
    findings_by_detector: dict[str, list[PIIFinding]]
    observations_by_detector: dict[str, list[OCRObservation]]
    latency_by_detector_ms: dict[str, float]

    @property
    def findings(self) -> list[PIIFinding]:
        return [finding for findings in self.findings_by_detector.values() for finding in findings]


class DeterministicDetectionPipeline:
    def __init__(self, detectors: list[Detector] | None = None, ocr_adapter: OCRAdapter | None = None):
        self.ocr_adapter = ocr_adapter or OCRAdapter()
        self.detectors = detectors or [QRDetector(), MetadataDetector(), FilenameDetector(), FaceDetector(), PatternDetector()]
        names = [detector.name for detector in self.detectors]
        if len(names) != len(set(names)):
            raise ValueError("detector names must be unique")

    def run(self, input_data: DetectionInput) -> DetectionResult:
        observations_by_detector: dict[str, list[OCRObservation]] = {}
        findings_by_detector: dict[str, list[PIIFinding]] = {}
        latency: dict[str, float] = {}

        start = perf_counter()
        ocr_observations = list(input_data.ocr_observations) or self.ocr_adapter.observe(input_data.image_path)
        latency[self.ocr_adapter.name] = (perf_counter() - start) * 1000
        observations_by_detector[self.ocr_adapter.name] = ocr_observations

        for detector in self.detectors:
            detector_input = DetectionInput(
                image_path=input_data.image_path,
                metadata=input_data.metadata,
                ocr_observations=ocr_observations,
            )
            start = perf_counter()
            findings_by_detector[detector.name] = detector.detect(detector_input)
            latency[detector.name] = (perf_counter() - start) * 1000
        return DetectionResult(findings_by_detector, observations_by_detector, latency)
