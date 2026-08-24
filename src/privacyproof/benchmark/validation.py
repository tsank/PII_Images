from __future__ import annotations

from pathlib import Path

from privacyproof.config.benchmark_v1 import BENCHMARK_V1_POLICY
from privacyproof.domain.enums import PIIType
from .models import BenchmarkCase, BenchmarkSet, BenchmarkTier, BenchmarkValidationIssue, BenchmarkValidationReport, SourceChannel


def validate_cases(cases: list[BenchmarkCase], root: Path | None = None) -> BenchmarkValidationReport:
    issues: list[BenchmarkValidationIssue] = []
    seen: set[str] = set()
    root = root or Path.cwd()

    for case in cases:
        if case.case_id in seen:
            issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="duplicate_case_id", message="case_id is duplicated"))
        seen.add(case.case_id)
        if not case.task_profile_id:
            issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="missing_task_profile", message="task_profile_id is required"))
        if case.benchmark_set == BenchmarkSet.CONTROLLED:
            if case.random_seed is None:
                issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="missing_random_seed", message="controlled generated cases require random_seed"))
            if not case.expected_utility_fields:
                issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="missing_utility", message="controlled cases require utility annotations"))
            if case.generation_method.value == "PROGRAMMATIC" and not (root / case.image_ref).exists():
                issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="missing_image", message=case.image_ref))
        if case.tier == BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL:
            if case.generation_method.value != "PROGRAMMATIC":
                issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="tier2_not_programmatic", message="Tier 2 cases must be generated programmatically"))
            if not case.visual_channels:
                issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="missing_visual_channels", message="Tier 2 cases require visual channel annotations"))
            sidecar = root / "tier2_controlled_adversarial" / "metadata" / f"{case.case_id}.json"
            if not sidecar.exists():
                issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="missing_metadata_sidecar", message=str(sidecar)))
            else:
                sidecar_data = __import__("json").loads(sidecar.read_text(encoding="utf-8"))
                for finding in case.expected_pii:
                    if finding.source_channel == SourceChannel.METADATA and finding.metadata_key not in sidecar_data:
                        issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="metadata_not_in_sidecar", message=finding.metadata_key or finding.ground_truth_id))
            for finding in case.expected_pii:
                if finding.category == PIIType.FACE and "face" not in case.visual_channels:
                    issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="face_visual_mismatch", message=finding.ground_truth_id))
                if finding.category == PIIType.QR_CODE and "qr" not in case.visual_channels:
                    issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="qr_visual_mismatch", message=finding.ground_truth_id))
                if finding.category == PIIType.FACE and finding.bbox:
                    image_path = root / case.image_ref
                    try:
                        from PIL import Image, ImageChops
                        image = Image.open(image_path).convert("RGB")
                        crop = image.crop(finding.bbox)
                        if ImageChops.difference(crop, Image.new("RGB", crop.size, "white")).getbbox() is None:
                            issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="face_region_empty", message=finding.ground_truth_id))
                    except (FileNotFoundError, OSError):
                        pass
                if finding.category == PIIType.QR_CODE and finding.encoded_payload:
                    try:
                        import cv2
                        image = cv2.imread(str(root / case.image_ref))
                        decoded, _, _ = cv2.QRCodeDetector().detectAndDecode(image)
                        if decoded != finding.encoded_payload:
                            issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="qr_payload_mismatch", message=finding.ground_truth_id))
                    except (ImportError, OSError):
                        pass
        if case.tier == BenchmarkTier.TIER3_CHALLENGE:
            if not case.challenge_tags:
                issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="missing_challenge_tags", message="Tier 3 cases require challenge tags"))
            if case.ground_truth_completeness >= 1.0:
                issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="challenge_completeness_unscoped", message="Tier 3 completeness should indicate approximate or partial annotation"))
        if not (root / case.manifest_ref).exists():
            issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="missing_manifest", message=case.manifest_ref))
        if case.privacy_policy_id != BENCHMARK_V1_POLICY.policy_id:
            issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="unknown_policy", message=case.privacy_policy_id))
        for finding in case.expected_pii:
            if finding.category not in PIIType:
                issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="invalid_category", message=str(finding.category)))
            if finding.hard_zero_expected and finding.category not in BENCHMARK_V1_POLICY.hard_zero_classes:
                issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="hard_zero_mismatch", message=finding.category.value))
            if finding.source_channel in {SourceChannel.METADATA, SourceChannel.FILENAME} and not finding.metadata_key and not finding.value:
                issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="missing_nonvisual_value", message=finding.ground_truth_id))
            if finding.category in {PIIType.QR_CODE, PIIType.BARCODE} and case.benchmark_set == BenchmarkSet.CONTROLLED and not finding.encoded_payload:
                issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="missing_encoded_payload", message=finding.ground_truth_id))
        if case.artifact_hash is not None and not case.artifact_hash.strip():
            issues.append(BenchmarkValidationIssue(case_id=case.case_id, code="empty_artifact_hash", message="artifact_hash is empty"))

    return BenchmarkValidationReport(valid=not issues, case_count=len(cases), issues=issues)
