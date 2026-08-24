from pathlib import Path

from PIL import Image

from privacyproof.domain.enums import ArtifactType
from privacyproof.domain.models import ArtifactVersion
from privacyproof.sanitization.lineage import sha256_file
from privacyproof.verification.blind import BlindPrivacyVerifier
from privacyproof.verification.models import BlindVerificationInput, VerificationStatus


class StubOCR:
    def observe(self, image_path: Path):
        from privacyproof.detection.base import OCRObservation
        return [OCRObservation("contact", 0.9)]


class GarbageOCR:
    def observe(self, image_path: Path):
        from privacyproof.detection.base import OCRObservation
        return [OCRObservation("655-0103", 0.12)]


class DuplicateOCR:
    def observe(self, image_path: Path):
        from privacyproof.detection.base import OCRObservation
        return [OCRObservation("avery@example.com", 0.9, (2, 2, 10, 4)), OCRObservation("avery@example.com", 0.8, (2, 2, 10, 4))]


def test_blind_input_contains_only_sanitized_context(tmp_path: Path) -> None:
    image = tmp_path / "sanitized.png"
    Image.new("RGB", (20, 20), "white").save(image)
    digest = sha256_file(image)
    version = ArtifactVersion(version_id="v1", artifact_ref=str(image), artifact_type=ArtifactType.SANITIZED, asset_hash=digest, hash=digest, created_by_stage="test", reason="test")
    blind_input = BlindVerificationInput(artifact_version=version, sanitized_metadata={"ColorSpace": "RGB"})

    assert set(blind_input.model_dump()) == {"artifact_version", "sanitized_metadata", "mime_type", "width", "height"}
    assert "original" not in blind_input.model_dump()
    assert "findings" not in blind_input.model_dump()
    assert "actions" not in blind_input.model_dump()


def test_missing_sanitized_artifact_is_verification_error(tmp_path: Path) -> None:
    version = ArtifactVersion(version_id="v1", artifact_ref=str(tmp_path / "missing.png"), artifact_type=ArtifactType.SANITIZED, asset_hash="hash", hash="hash", created_by_stage="test", reason="test")

    result = BlindPrivacyVerifier(StubOCR()).verify(BlindVerificationInput(artifact_version=version))

    assert result.status == VerificationStatus.VERIFICATION_ERROR
    assert result.findings == []


def test_low_confidence_ocr_garbage_is_not_residual_pii(tmp_path: Path) -> None:
    image = tmp_path / "sanitized.png"
    Image.new("RGB", (20, 20), "white").save(image)
    digest = sha256_file(image)
    version = ArtifactVersion(version_id="v1", artifact_ref=str(image), artifact_type=ArtifactType.SANITIZED, asset_hash=digest, hash=digest, created_by_stage="test", reason="test")

    result = BlindPrivacyVerifier(GarbageOCR()).verify(BlindVerificationInput(artifact_version=version))

    assert result.status == VerificationStatus.VERIFIED_CLEAN


def test_blind_multipass_duplicate_is_one_residual_occurrence(tmp_path: Path) -> None:
    image = tmp_path / "sanitized.png"
    Image.new("RGB", (20, 20), "white").save(image)
    digest = sha256_file(image)
    version = ArtifactVersion(version_id="v1", artifact_ref=str(image), artifact_type=ArtifactType.SANITIZED, asset_hash=digest, hash=digest, created_by_stage="test", reason="test")

    result = BlindPrivacyVerifier(DuplicateOCR()).verify(BlindVerificationInput(artifact_version=version))

    assert len([finding for finding in result.findings if finding.finding_type == "EMAIL"]) == 1
    assert result.findings[0].bbox == (2, 2, 12, 6)
