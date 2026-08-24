from pathlib import Path

import cv2
import qrcode
from PIL import Image

from privacyproof.domain.enums import ArtifactType
from privacyproof.domain.models import ArtifactVersion, RedactionAction
from privacyproof.sanitization.executor import sanitize_artifact
from privacyproof.sanitization.lineage import sha256_file
from privacyproof.sanitization.planner import RedactionPlan


def test_full_qr_region_is_neutralized(tmp_path: Path) -> None:
    source = tmp_path / "qr.png"
    image = Image.new("RGB", (300, 300), "white")
    image.paste(qrcode.make("SYNTHETIC|EMP-TEST-42-001").convert("RGB"), (20, 20))
    image.save(source)
    digest = sha256_file(source)
    version = ArtifactVersion(version_id="i0", artifact_ref=str(source), artifact_type=ArtifactType.ORIGINAL, asset_hash=digest, hash=digest, created_by_stage="test", reason="test")
    plan = RedactionPlan(actions=[RedactionAction(id="qr", action_type="neutralize_code", bbox=(20, 20, 300, 300))])

    result = sanitize_artifact(source, version, plan, tmp_path / "out")

    assert result.qr_neutralized == 1
    assert cv2.QRCodeDetector().detectAndDecode(cv2.imread(result.output_path))[0] == ""
