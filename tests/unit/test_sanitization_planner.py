from privacyproof.domain.enums import DecisionAction, PIIType
from privacyproof.domain.models import PIIFinding, RedactionDecision
from privacyproof.sanitization.planner import build_redaction_plan


def _finding(identifier: str, category: PIIType, bbox=None) -> PIIFinding:
    return PIIFinding(id=identifier, category=category, bbox=bbox, confidence=1.0)


def test_planner_only_protects_and_keeps_review_unresolved() -> None:
    findings = {"protect": _finding("protect", PIIType.EMAIL, (1, 1, 20, 20)), "preserve": _finding("preserve", PIIType.NAME), "review": _finding("review", PIIType.PHONE, (2, 2, 10, 10))}
    decisions = [
        RedactionDecision(id="d1", finding_id="protect", action=DecisionAction.PROTECT),
        RedactionDecision(id="d2", finding_id="preserve", action=DecisionAction.PRESERVE),
        RedactionDecision(id="d3", finding_id="review", action=DecisionAction.REVIEW),
    ]
    plan = build_redaction_plan(decisions, findings)

    assert len(plan.actions) == 1
    assert plan.actions[0].action_type == "mask_region"
    assert plan.skipped_preserve_ids == ["preserve"]
    assert plan.unresolved_review_ids == ["review"]


def test_planner_maps_metadata_filename_face_and_qr() -> None:
    findings = {
        "meta": _finding("meta", PIIType.EXIF_GPS),
        "file": PIIFinding(id="file", category=PIIType.EMPLOYEE_ID, text_excerpt="EMP-TEST-42-001", raw_evidence_ref="filename"),
        "face": _finding("face", PIIType.FACE, (1, 1, 20, 20)),
        "qr": _finding("qr", PIIType.QR_CODE, (40, 40, 80, 80)),
    }
    decisions = [RedactionDecision(id=f"d-{key}", finding_id=key, action=DecisionAction.PROTECT) for key in findings]
    plan = build_redaction_plan(decisions, findings)

    assert [action.action_type for action in plan.actions] == ["strip_metadata", "sanitize_filename", "mask_face", "neutralize_code"]
