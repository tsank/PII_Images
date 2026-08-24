from pathlib import Path

from privacyproof.domain.enums import ArtifactType
from privacyproof.domain.models import ArtifactVersion
from privacyproof.verification.coverage import CoverageVerifier
from privacyproof.verification.models import CoverageVerificationInput


def _version() -> ArtifactVersion:
    return ArtifactVersion(version_id="v1", artifact_ref="sanitized.png", artifact_type=ArtifactType.SANITIZED, asset_hash="hash", hash="hash", created_by_stage="test", reason="test")


def test_coverage_reports_terminal_states() -> None:
    result = CoverageVerifier().verify(CoverageVerificationInput(original_finding_ids=["protected", "preserved", "review", "failed", "missing"], protected_finding_ids=["protected"], preserved_finding_ids=["preserved"], review_finding_ids=["review"], failed_action_finding_ids=["failed"], sanitized_artifact_version=_version()))
    states = {item.original_finding_id: item.coverage_status for item in result.findings}

    assert states == {"protected": "PROTECTED", "preserved": "PRESERVED_BY_POLICY", "review": "REVIEW_PENDING", "failed": "ACTION_FAILED", "missing": "MISSING_ACTION"}
    assert result.coverage_percentage == 0.4
