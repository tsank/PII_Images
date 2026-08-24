from pathlib import Path

from PIL import Image, ImageDraw

from privacyproof.domain.enums import ArtifactType
from privacyproof.domain.models import ArtifactVersion
from privacyproof.sanitization.lineage import sha256_file
from privacyproof.verification.models import UtilityVerificationInput
from privacyproof.verification.utility import UtilityVerifier


class StubOCR:
    def observe(self, image_path: Path):
        from privacyproof.detection.base import OCRObservation
        return [OCRObservation("Vendor Northstar Total amount 248.73", 0.9)]


def test_utility_verifier_recovers_required_fields(tmp_path: Path) -> None:
    image = tmp_path / "sanitized.png"
    Image.new("RGB", (200, 100), "white").save(image)
    digest = sha256_file(image)
    version = ArtifactVersion(version_id="v1", artifact_ref=str(image), artifact_type=ArtifactType.SANITIZED, asset_hash=digest, hash=digest, created_by_stage="test", reason="test")
    result = UtilityVerifier(StubOCR()).verify(UtilityVerificationInput(artifact_version=version, required_fields={"vendor": "Northstar", "total_amount": "248.73", "tax_amount": "19.90"}))

    assert result.task_utility_score == 2 / 3
    assert result.required_fields_lost == ["tax_amount"]
    assert len(result.findings) == 3
