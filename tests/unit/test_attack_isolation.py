from pathlib import Path

from privacyproof.attack.base import AttackInput


def test_attack_input_exposes_only_current_artifact_context(tmp_path: Path) -> None:
    image = tmp_path / "sanitized.png"
    image.write_bytes(b"artifact")
    attack_input = AttackInput(image, {"ColorSpace": "RGB"})

    assert attack_input.artifact_path == image
    assert attack_input.metadata == {"ColorSpace": "RGB"}
    assert not hasattr(attack_input, "ground_truth")
    assert not hasattr(attack_input, "original_image")
    assert not hasattr(attack_input, "redaction_actions")
