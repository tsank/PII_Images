from privacyproof.domain.enums import FindingSource, PIIType
from privacyproof.domain.models import PIIFinding
from privacyproof.fusion.grouping import fuse_groups, group_findings
from privacyproof.fusion.normalization import normalize_finding
from privacyproof.sanitization.planner import build_redaction_plan
from privacyproof.domain.enums import DecisionAction
from privacyproof.domain.models import RedactionDecision


def _finding(identifier: str, value: str, source: FindingSource = FindingSource.OCR) -> PIIFinding:
    return PIIFinding(id=identifier, category=PIIType.EMAIL, text_excerpt=value, confidence=0.8, source=source, detector_name=source.value.lower())


def test_normalization_preserves_raw_value_and_normalizes_email() -> None:
    finding = _finding("email", "Avery.Chen@EXAMPLE.com")
    normalized = normalize_finding(finding)

    assert normalized.normalized_value == "avery.chen@example.com"
    assert finding.text_excerpt == "Avery.Chen@EXAMPLE.com"


def test_ocr_and_regex_same_email_form_one_group() -> None:
    groups = group_findings([_finding("ocr", "avery.chen@example.com"), _finding("regex", "Avery.Chen@example.com", FindingSource.REGEX)])

    assert len(groups) == 1
    assert fuse_groups([item.finding for item in groups[0]])[0].dependency_summary.startswith("OCR-derived")


def test_different_emails_remain_separate() -> None:
    assert len(group_findings([_finding("one", "one@example.com"), _finding("two", "two@example.com")])) == 2


def test_repeated_email_occurrences_keep_separate_geometry_and_actions() -> None:
    findings = [_finding("email-one", "same@example.com"), _finding("email-two", "same@example.com")]
    findings[0].bbox = (10, 10, 100, 20)
    findings[1].bbox = (10, 50, 100, 60)

    assert len(group_findings(findings)) == 2
    plan = build_redaction_plan(
        [RedactionDecision(finding_id=finding.id or "", action=DecisionAction.PROTECT) for finding in findings],
        {finding.id or "": finding for finding in findings},
    )
    assert len(plan.actions) == 2
    assert {action.region_id for action in plan.actions} == {"email-one", "email-two"}
