from __future__ import annotations

from privacyproof.domain.enums import EvidenceType, FindingSource, PIIType
from privacyproof.domain.models import PIIFinding
from .base import DetectionInput, finding_id


class FaceDetector:
    name = "opencv_haar_face"
    family = "face"
    version = "1"

    def __init__(self, scale_factor: float = 1.1, min_neighbors: int = 5):
        self.scale_factor = scale_factor
        self.min_neighbors = min_neighbors

    def detect(self, input_data: DetectionInput) -> list[PIIFinding]:
        try:
            import cv2
        except ImportError as exc:
            raise RuntimeError("opencv-python-headless is required for face detection") from exc

        image = cv2.imread(str(input_data.image_path))
        if image is None:
            return []
        cascade = cv2.CascadeClassifier(str(cv2.data.haarcascades + "haarcascade_frontalface_default.xml"))
        if cascade.empty():
            return []
        gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
        faces = cascade.detectMultiScale(gray, scaleFactor=self.scale_factor, minNeighbors=self.min_neighbors)
        findings: list[PIIFinding] = []
        for index, (x, y, width, height) in enumerate(faces):
            findings.append(PIIFinding(
                id=finding_id(self.name, str(index)),
                category=PIIType.FACE,
                subtype="face_region",
                confidence=1.0,
                source=FindingSource.FACE,
                detector_name=self.name,
                evidence_type=EvidenceType.FACE,
                location=(int(x), int(y), int(x + width), int(y + height)),
                raw_evidence_ref="opencv_haar",
                hard_zero_flag=True,
            ))
        return findings
