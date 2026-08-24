from pathlib import Path

from PIL import Image

from privacyproof.detection.base import DetectionInput
from privacyproof.detection.face import FaceDetector


def test_face_detector_does_not_report_blank_image(tmp_path: Path) -> None:
    image_path = tmp_path / "blank.png"
    Image.new("RGB", (160, 120), "white").save(image_path)

    assert FaceDetector().detect(DetectionInput(image_path)) == []
