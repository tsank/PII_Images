from __future__ import annotations

from privacyproof.domain.models import BlindVerificationFinding, CoverageVerificationFinding, CriticFinding


def find_under_redaction(blind_findings: list[BlindVerificationFinding], coverage_findings: list[CoverageVerificationFinding]) -> list[CriticFinding]:
    findings: list[CriticFinding] = []
    for finding in blind_findings:
        findings.append(CriticFinding(id=f"critic:under:{finding.id}", critique_type="residual_privacy", under_redaction_or_over_redaction="under_redaction", severity=max(1.0, finding.residual_risk), evidence_ref=finding.evidence_ref, recommendation="send residual evidence to corrective policy decision", affected_candidates=[finding.id], structured_summary=f"blind verification found residual {finding.finding_type}"))
    for finding in coverage_findings:
        if finding.coverage_status not in {"PROTECTED", "PRESERVED_BY_POLICY"}:
            findings.append(CriticFinding(id=f"critic:under:coverage:{finding.id}", critique_type="coverage_gap", under_redaction_or_over_redaction="under_redaction", severity=1.0, evidence_ref=finding.evidence_ref, recommendation="resolve missing or failed coverage", affected_candidates=[finding.original_finding_id], structured_summary=f"coverage state is {finding.coverage_status}"))
    return findings
