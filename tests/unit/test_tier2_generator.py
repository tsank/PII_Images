from pathlib import Path

from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkTier
from privacyproof.benchmark.tier2_generator import generate_tier2_benchmark
from privacyproof.domain.enums import PIIType


def test_tier2_generates_twenty_richer_cases(tmp_path: Path) -> None:
    root = tmp_path / "benchmark"
    cases = generate_tier2_benchmark(root, seed=42, cases=20)

    assert len(cases) == 20
    assert all(case.tier == BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL for case in cases)
    assert all(case.expected_utility_fields for case in cases)
    assert all((root / case.image_ref).exists() for case in cases)
    assert all((root / case.manifest_ref).exists() for case in cases)

    channels = {channel for case in cases for channel in case.visual_channels}
    assert {"face", "badge", "qr", "handwriting", "metadata", "filename", "contextual", "tiny_text", "background_text"} <= channels


def test_tier2_face_and_qr_annotations_have_visual_regions(tmp_path: Path) -> None:
    cases = generate_tier2_benchmark(tmp_path / "benchmark", seed=42, cases=20)

    face_cases = [case for case in cases if any(f.category == PIIType.FACE for f in case.expected_pii)]
    qr_cases = [case for case in cases if any(f.category == PIIType.QR_CODE for f in case.expected_pii)]
    assert face_cases and all("face" in case.visual_channels for case in face_cases)
    assert qr_cases and all(next(f for f in case.expected_pii if f.category == PIIType.QR_CODE).encoded_payload for case in qr_cases)
