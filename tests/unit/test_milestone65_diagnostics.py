from pathlib import Path

from PIL import Image

from privacyproof.domain.enums import ArtifactType, DecisionAction, PIIType
from privacyproof.domain.models import ArtifactVersion, PIIFinding, RedactionDecision
from privacyproof.sanitization.actions import action_for_finding
from privacyproof.sanitization.executor import sanitize_artifact
from privacyproof.sanitization.lineage import sha256_file
from privacyproof.sanitization.planner import build_redaction_plan
from privacyproof.verification.blind import BlindPrivacyVerifier
from privacyproof.verification.models import BlindVerificationInput


def test_padding_is_bounded_and_recorded(tmp_path: Path) -> None:
    source = tmp_path / "source.png"
    Image.new("RGB", (40, 40), "white").save(source)
    finding = PIIFinding(id="email", category=PIIType.EMAIL, bbox=(5, 5, 20, 20), confidence=1.0)
    decision = RedactionDecision(id="d1", finding_id="email", action=DecisionAction.PROTECT)
    action = action_for_finding(finding, decision)
    result = sanitize_artifact(source, ArtifactVersion(version_id="i0", artifact_ref=str(source), artifact_type=ArtifactType.ORIGINAL, asset_hash=sha256_file(source), hash=sha256_file(source), created_by_stage="test", reason="test"), build_redaction_plan([decision], {"email": finding}), tmp_path / "out")

    assert 0 < action.padding <= 32
    assert result.trace.padding_by_action[action.id] == action.padding


def test_duplicate_occurrences_receive_independent_actions(tmp_path: Path) -> None:
    findings = {
        "first": PIIFinding(id="first", category=PIIType.EMPLOYEE_ID, bbox=(1, 1, 20, 10), text_excerpt="EMP-TEST-42-001"),
        "second": PIIFinding(id="second", category=PIIType.EMPLOYEE_ID, bbox=(1, 20, 20, 30), text_excerpt="EMP-TEST-42-001"),
    }
    decisions = [RedactionDecision(id="d1", finding_id="first", action=DecisionAction.PROTECT), RedactionDecision(id="d2", finding_id="second", action=DecisionAction.PROTECT)]
    plan = build_redaction_plan(decisions, findings)

    assert len(plan.actions) == 2
    assert {action.region_id for action in plan.actions} == {"first", "second"}


def test_masked_artifact_is_verified_fresh(tmp_path: Path) -> None:
    source = tmp_path / "source.png"
    Image.new("RGB", (40, 40), "white").save(source)
    version = ArtifactVersion(version_id="i0", artifact_ref=str(source), artifact_type=ArtifactType.ORIGINAL, asset_hash=sha256_file(source), hash=sha256_file(source), created_by_stage="test", reason="test")
    finding = PIIFinding(id="email", category=PIIType.EMAIL, bbox=(1, 1, 39, 39), text_excerpt="a@example.com")
    plan = build_redaction_plan([RedactionDecision(id="d1", finding_id="email", action=DecisionAction.PROTECT)], {"email": finding})
    sanitized = sanitize_artifact(source, version, plan, tmp_path / "out")
    blind = BlindPrivacyVerifier().verify(BlindVerificationInput(artifact_version=sanitized.artifact_version, sanitized_metadata={}))

    assert blind.findings == []
