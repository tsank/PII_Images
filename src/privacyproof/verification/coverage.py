from __future__ import annotations

from privacyproof.domain.models import CoverageVerificationFinding
from .models import CoverageVerificationInput, CoverageVerificationResult


class CoverageVerifier:
    verifier_name = "coverage_v1"

    def verify(self, input_data: CoverageVerificationInput) -> CoverageVerificationResult:
        findings: list[CoverageVerificationFinding] = []
        protected = set(input_data.protected_finding_ids)
        preserved = set(input_data.preserved_finding_ids)
        review = set(input_data.review_finding_ids)
        failed = set(input_data.failed_action_finding_ids)
        residual = set(input_data.residual_finding_ids)
        for finding_id in input_data.original_finding_ids:
            if finding_id in residual:
                state = "RESIDUAL_DETECTED"
                matched = False
            elif finding_id in failed:
                state = "ACTION_FAILED"
                matched = False
            elif finding_id in protected:
                state = "PROTECTED"
                matched = True
            elif finding_id in preserved:
                state = "PRESERVED_BY_POLICY"
                matched = True
            elif finding_id in review:
                state = "REVIEW_PENDING"
                matched = False
            else:
                state = "MISSING_ACTION"
                matched = False
            findings.append(CoverageVerificationFinding(id=f"coverage:{finding_id}", original_finding_id=finding_id, terminal_state=state, matched_or_missing=matched, coverage_status=state, residual_risk=1.0 if not matched else 0.0, evidence_ref=input_data.sanitized_artifact_version.version_id))
        covered = sum(item.matched_or_missing for item in findings)
        return CoverageVerificationResult(findings=findings, coverage_percentage=covered / len(findings) if findings else 1.0)
