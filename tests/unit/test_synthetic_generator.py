from pathlib import Path

from privacyproof.benchmark.generator import generate_controlled_benchmark
from privacyproof.domain.enums import PIIType


def test_generator_creates_requested_cases_and_manifests(tmp_path: Path) -> None:
    cases = generate_controlled_benchmark(tmp_path / "benchmark", seed=42, cases=20)

    assert len(cases) == 20
    assert all(case.expected_utility_fields for case in cases)
    assert all((tmp_path / "benchmark" / case.image_ref).exists() for case in cases)
    assert all((tmp_path / "benchmark" / case.manifest_ref).exists() for case in cases)


def test_same_seed_reproduces_case_definitions(tmp_path: Path) -> None:
    first = generate_controlled_benchmark(tmp_path / "first", seed=42, cases=4)
    second = generate_controlled_benchmark(tmp_path / "second", seed=42, cases=4)

    assert [case.model_dump(exclude={"artifact_hash"}) for case in first] == [case.model_dump(exclude={"artifact_hash"}) for case in second]


def test_different_seed_changes_synthetic_values(tmp_path: Path) -> None:
    first = generate_controlled_benchmark(tmp_path / "first", seed=42, cases=4)
    second = generate_controlled_benchmark(tmp_path / "second", seed=99, cases=4)

    assert first[0].expected_utility_fields != second[0].expected_utility_fields


def test_controlled_qr_payload_is_recorded(tmp_path: Path) -> None:
    cases = generate_controlled_benchmark(tmp_path / "benchmark", seed=42, cases=10)
    qr_case = next(case for case in cases if any(f.category == PIIType.QR_CODE for f in case.expected_pii))
    finding = next(finding for finding in qr_case.expected_pii if finding.category == PIIType.QR_CODE)

    assert finding.encoded_payload
    assert (tmp_path / "benchmark" / qr_case.image_ref).exists()
