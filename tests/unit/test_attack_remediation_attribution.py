from privacyproof.domain.enums import PIIType
from privacyproof.domain.models import AttackFinding
from privacyproof.evaluation.milestone8 import _attack_matches_truth
from privacyproof.benchmark.models import GroundTruthPII, SourceChannel


def test_remediated_attack_signal_matches_original_truth() -> None:
    truth = GroundTruthPII(ground_truth_id="employee", category=PIIType.EMPLOYEE_ID, value="EMP-TEST-42-001", source_channel=SourceChannel.PRINTED_TEXT)
    attack = AttackFinding(id="a", attack_name="ocr", attack_family="ocr_recovery", success=True, recovered_signal="EMPTEST42001", category=PIIType.EMPLOYEE_ID, confidence=1.0, artifact_version="i1")

    assert _attack_matches_truth(attack, truth)
