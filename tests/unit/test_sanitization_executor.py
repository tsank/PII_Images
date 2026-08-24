from pathlib import Path

from PIL import Image, ImageDraw

from privacyproof.domain.enums import ArtifactType
from privacyproof.domain.models import ArtifactVersion, RedactionAction
from privacyproof.sanitization.executor import sanitize_artifact
from privacyproof.sanitization.planner import RedactionPlan
from privacyproof.sanitization.lineage import sha256_file


def _source(path: Path) -> ArtifactVersion:
    digest = sha256_file(path)
    return ArtifactVersion(version_id="original", artifact_ref=str(path), artifact_type=ArtifactType.ORIGINAL, asset_hash=digest, hash=digest, created_by_stage="test", reason="test")


def test_masking_keeps_original_immutable_and_creates_lineage(tmp_path: Path) -> None:
    source = tmp_path / "input.png"
    image = Image.new("RGB", (100, 80), "white")
    ImageDraw.Draw(image).rectangle((10, 10, 40, 40), fill="red")
    image.save(source)
    original_hash = sha256_file(source)
    plan = RedactionPlan(actions=[RedactionAction(id="a1", action_type="mask_region", bbox=(-10, -10, 45, 45), region_id="f1")])

    result = sanitize_artifact(source, _source(source), plan, tmp_path / "out")

    assert sha256_file(source) == original_hash
    assert result.trace.execution_success
    assert result.artifact_version is not None
    assert result.artifact_version.parent_version_id == "original"
    assert result.artifact_version.version_number == 1
    assert result.artifact_version.asset_hash != original_hash
    assert Image.open(result.output_path).getpixel((20, 20)) == (0, 0, 0)


def test_invalid_region_is_structured_failure(tmp_path: Path) -> None:
    source = tmp_path / "input.png"
    Image.new("RGB", (20, 20), "white").save(source)
    plan = RedactionPlan(actions=[RedactionAction(id="bad", action_type="mask_region", bbox=(50, 50, 60, 60))])

    result = sanitize_artifact(source, _source(source), plan, tmp_path / "out")

    assert not result.trace.execution_success
    assert result.action_results[0].status == "invalid"
