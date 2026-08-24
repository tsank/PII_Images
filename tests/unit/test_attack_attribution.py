from privacyproof.domain.enums import PIIType
from privacyproof.domain.models import AttackFinding, BlindVerificationFinding
from privacyproof.evaluation.milestone8 import _attack_matches_blind, _attack_matches_truth
from privacyproof.benchmark.models import GroundTruthPII, SourceChannel


def _attack(version: str, signal: str = "5550101") -> AttackFinding:
    return AttackFinding(id="a", attack_name="ocr", attack_family="ocr_recovery", success=True, recovered_signal=signal, category=PIIType.PHONE, confidence=0.9, artifact_version=version)


def test_equivalent_blind_and_attack_finding_is_not_attack_only() -> None:
    blind = BlindVerificationFinding(id="b", verifier_name="blind", verifier_family="deterministic", residual_risk=1.0, confidence=0.9, finding_type="PHONE", evidence_ref="5550101", notable_notes="5550101")
    assert _attack_matches_blind(_attack("i1"), blind)


def test_attack_finding_absent_from_blind_is_attack_only_candidate() -> None:
    blind = BlindVerificationFinding(id="b", verifier_name="blind", verifier_family="deterministic", residual_risk=1.0, confidence=0.9, finding_type="EMAIL", evidence_ref="email", notable_notes="email")
    assert not _attack_matches_blind(_attack("i1"), blind)


def test_attack_signal_matches_ground_truth_only_when_category_and_value_match() -> None:
    truth = GroundTruthPII(ground_truth_id="phone", category=PIIType.PHONE, value="555-0101", source_channel=SourceChannel.PRINTED_TEXT)
    assert _attack_matches_truth(_attack("i1"), truth)
    assert not _attack_matches_truth(_attack("i1", "garbage"), truth)


def test_artifact_versions_are_not_part_of_equivalent_finding_identity() -> None:
    blind = BlindVerificationFinding(id="b", verifier_name="blind", verifier_family="deterministic", residual_risk=1.0, confidence=0.9, finding_type="PHONE", evidence_ref="5550101", notable_notes="5550101")
    assert _attack_matches_blind(_attack("i2"), blind)


def test_different_artifact_versions_are_not_equivalent() -> None:
    blind = BlindVerificationFinding(id="b", verifier_name="blind", verifier_family="deterministic", residual_risk=1.0, confidence=0.9, finding_type="PHONE", evidence_ref="5550101", notable_notes="5550101", artifact_version="i1")
    assert not _attack_matches_blind(_attack("i2"), blind)
