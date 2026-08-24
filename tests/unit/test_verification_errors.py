from pathlib import Path

from privacyproof.domain.enums import ArtifactType
from privacyproof.domain.models import ArtifactVersion
from privacyproof.verification.blind import BlindPrivacyVerifier
from privacyproof.verification.models import BlindVerificationInput, VerificationStatus


class FailingOCR:
    def observe(self, image_path: Path):
        raise RuntimeError("synthetic OCR failure")


def test_verifier_failure_is_not_clean(tmp_path: Path) -> None:
    version = ArtifactVersion(version_id="v1", artifact_ref=str(tmp_path / "present.png"), artifact_type=ArtifactType.SANITIZED, asset_hash="hash", hash="hash", created_by_stage="test", reason="test")
    (tmp_path / "present.png").write_bytes(b"not an image")

    result = BlindPrivacyVerifier(FailingOCR()).verify(BlindVerificationInput(artifact_version=version))

    assert result.status == VerificationStatus.VERIFICATION_ERROR
    assert result.status != VerificationStatus.VERIFIED_CLEAN
