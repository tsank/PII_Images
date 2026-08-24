from __future__ import annotations

from privacyproof.benchmark.models import GroundTruthUtilityField
from privacyproof.domain.models import RedactionAction, UtilityFinding, CriticFinding


def find_over_redaction(actions: list[RedactionAction], utility_findings: list[UtilityFinding], utility_fields: list[GroundTruthUtilityField]) -> list[CriticFinding]:
    lost = {finding.field_impacted for finding in utility_findings if not finding.pass_fail and finding.field_impacted}
    findings: list[CriticFinding] = []
    for field in utility_fields:
        if field.field_name not in lost:
            continue
        affected = [action.id or "" for action in actions if action.bbox]
        findings.append(CriticFinding(id=f"critic:over:{field.field_name}", critique_type="required_utility_loss", under_redaction_or_over_redaction="over_redaction", severity=1.0, evidence_ref=f"utility:{field.field_name}", recommendation="do not add further destructive masking; utility loss requires policy handling", affected_candidates=affected, structured_summary=f"required utility field {field.field_name} was not recovered"))
    return findings
