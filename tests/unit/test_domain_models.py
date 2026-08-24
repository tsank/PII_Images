from __future__ import annotations

from privacyproof.domain.enums import (
    ArtifactType,
    ClosureStatus,
    DecisionAction,
    FindingSource,
    PIIType,
    ReleaseDecision,
)
from privacyproof.domain.models import (
    ArtifactVersion,
    ClosureEvaluation,
    ImageAsset,
    PIIFinding,
    PrivacyCertificate,
    RedactionAction,
    RedactionDecision,
    TaskProfile,
)


def test_image_asset_round_trip() -> None:
    asset = ImageAsset(
        asset_id="img_123",
        path="/tmp/invoice.jpg",
        artifact_type=ArtifactType.IMAGE,
        width=400,
        height=100,
        checksum="abc123",
    )

    assert asset.asset_id == "img_123"
    assert asset.artifact_type == ArtifactType.IMAGE
    assert asset.width == 400


def test_task_profile_creates_defaults() -> None:
    task = TaskProfile(
        task_id="task_01",
        name="invoice_processing",
        privacy_budget=0.1,
        utility_threshold=0.8,
    )

    assert task.task_id == "task_01"
    assert task.utility_threshold == 0.8
    assert task.max_acceptable_risk >= 0.0


def test_pii_finding_and_redaction_decision() -> None:
    finding = PIIFinding(
        finding_id="f_1",
        pii_type=PIIType.EMAIL,
        location=(10, 20, 30, 40),
        confidence=0.97,
        source=FindingSource.OCR,
    )

    decision = RedactionDecision(
        finding_id=finding.finding_id,
        action=DecisionAction.PROTECT,
        rationale="High risk email address",
        required_actions=[
            RedactionAction(
                action_type="blur",
                coordinates=(10, 20, 30, 40),
                strength=0.9,
            )
        ],
        release_decision=ReleaseDecision.RESTRICTED,
        confidence=0.91,
    )

    assert finding.pii_type == PIIType.EMAIL
    assert decision.action == DecisionAction.PROTECT
    assert decision.required_actions[0].strength == 0.9


def test_closure_evaluation_and_certificate() -> None:
    evaluation = ClosureEvaluation(
        status=ClosureStatus.CLOSED,
        privacy_score=0.93,
        utility_score=0.81,
        residual_risk=0.07,
        requires_human_review=False,
    )

    certificate = PrivacyCertificate(
        certificate_id="cert_01",
        evaluation=evaluation,
        artifact_version=ArtifactVersion(
            version_id="v1",
            asset_id="img_01",
            asset_hash="hash",
            created_at="2024-01-01T00:00:00Z",
        ),
        approved_by="policy",
        release_decision=ReleaseDecision.RESTRICTED,
    )

    assert evaluation.status == ClosureStatus.CLOSED
    assert certificate.release_decision == ReleaseDecision.RESTRICTED
    assert certificate.evaluation.privacy_score == 0.93
