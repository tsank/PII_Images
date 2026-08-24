from pathlib import Path

from PIL import Image

from privacyproof.domain.enums import ArtifactType
from privacyproof.domain.models import ArtifactVersion, RedactionAction
from privacyproof.sanitization.executor import sanitize_artifact
from privacyproof.sanitization.lineage import sha256_file
from privacyproof.sanitization.planner import RedactionPlan


def test_metadata_removed_and_non_sensitive_preserved(tmp_path: Path) -> None:
    source = tmp_path / "source.png"
    Image.new("RGB", (20, 20), "white").save(source)
    digest = sha256_file(source)
    version = ArtifactVersion(version_id="i0", artifact_ref=str(source), artifact_type=ArtifactType.ORIGINAL, asset_hash=digest, hash=digest, created_by_stage="test", reason="test")
    plan = RedactionPlan(actions=[RedactionAction(id="meta", action_type="strip_metadata")])

    result = sanitize_artifact(source, version, plan, tmp_path / "out", metadata={"Author": "Synthetic", "ColorSpace": "RGB"})
    metadata = (Path(result.output_path).with_suffix(".metadata.json")).read_text()

    assert "Author" not in metadata
    assert "ColorSpace" in metadata
    assert result.metadata_sanitized


def test_filename_sanitization_preserves_extension(tmp_path: Path) -> None:
    source = tmp_path / "avery_EMP-TEST-42-001.png"
    Image.new("RGB", (20, 20), "white").save(source)
    digest = sha256_file(source)
    version = ArtifactVersion(version_id="i0", artifact_ref=str(source), artifact_type=ArtifactType.ORIGINAL, asset_hash=digest, hash=digest, created_by_stage="test", reason="test")
    plan = RedactionPlan(actions=[RedactionAction(id="file", action_type="sanitize_filename")])

    result = sanitize_artifact(source, version, plan, tmp_path / "out")

    assert Path(result.output_path).suffix == ".png"
    assert Path(result.output_path).name != source.name
    assert result.trace.original_filename == source.name
