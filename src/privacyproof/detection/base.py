from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, Sequence

from privacyproof.domain.models import PIIFinding


@dataclass(frozen=True)
class OCRObservation:
    text: str
    confidence: float
    bbox: tuple[int, int, int, int] | None = None
    page: int = 0
    engine: str = ""


@dataclass(frozen=True)
class DetectionInput:
    image_path: Path
    metadata: dict[str, Any] = field(default_factory=dict)
    ocr_observations: Sequence[OCRObservation] = field(default_factory=tuple)


class Detector(Protocol):
    name: str
    family: str
    version: str

    def detect(self, input_data: DetectionInput) -> list[PIIFinding]:
        ...


def finding_id(detector_name: str, suffix: str) -> str:
    return f"{detector_name}:{suffix}"
