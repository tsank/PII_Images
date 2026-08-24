from __future__ import annotations

from privacyproof.domain.enums import EvidenceType, FindingSource, PIIType
from privacyproof.domain.models import PIIFinding
from .base import DetectionInput, finding_id


class QRDetector:
    name = "opencv_qr"
    family = "qr"
    version = "1"

    def detect(self, input_data: DetectionInput) -> list[PIIFinding]:
        try:
            import cv2
        except ImportError as exc:
            raise RuntimeError("opencv-python-headless is required for QR detection") from exc

        image = cv2.imread(str(input_data.image_path))
        if image is None:
            return []
        detector = cv2.QRCodeDetector()
        payload, points, _ = detector.detectAndDecode(image)
        if not payload:
            return []
        location = None
        if points is not None and len(points) > 0:
            corners = points[0]
            xs = [int(point[0]) for point in corners]
            ys = [int(point[1]) for point in corners]
            location = (min(xs), min(ys), max(xs), max(ys))
        return [PIIFinding(
            id=finding_id(self.name, payload),
            category=PIIType.QR_CODE,
            subtype="decoded_payload",
            confidence=1.0,
            source=FindingSource.QR_BARCODE,
            detector_name=self.name,
            evidence_type=EvidenceType.QR_BARCODE,
            location=location,
            text_excerpt=payload,
            raw_evidence_ref="qr_payload",
            hard_zero_flag=True,
        )]
