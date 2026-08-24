from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkTier
from privacyproof.domain.enums import ArtifactType, DecisionAction
from privacyproof.domain.models import ArtifactVersion, RedactionDecision
from privacyproof.evaluation.milestone5 import _metadata_for_case, _oracle_plan, _version
from privacyproof.detection.base import DetectionInput
from privacyproof.detection.pipeline import DeterministicDetectionPipeline
from privacyproof.sanitization.executor import SanitizationResult, sanitize_artifact
from privacyproof.verification.blind import BlindPrivacyVerifier
from privacyproof.verification.coverage import CoverageVerifier
from privacyproof.verification.models import BlindVerificationInput, CoverageVerificationInput, UtilityVerificationInput, VerificationStatus
from privacyproof.verification.utility import UtilityVerifier


class VerificationCaseResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: str
    sanitization_mode: str
    blind_status: str
    blind_residual_count: int
    hard_zero_residual_count: int
    coverage_percentage: float
    coverage_status: dict[str, int]
    task_utility_score: float
    required_fields_lost: list[str] = Field(default_factory=list)
    verification_error: str | None = None


class VerificationTierReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cases_processed: int
    blind_residual_count: int
    hard_zero_residual_count: int
    per_category_residuals: dict[str, int]
    metadata_leakage_count: int
    encoded_leakage_count: int
    face_residual_count: int
    coverage_percentage: float
    coverage_states: dict[str, int]
    task_utility_score: float
    required_fields_lost: list[str]
    oracle_region_retention_score: float
    utility_field_diagnostics: dict[str, dict[str, int]] = Field(default_factory=dict)
    visually_preserved_ocr_missed: list[str] = Field(default_factory=list)
    verification_failures: int
    verification_unavailable: int
    latency_ms: dict[str, float]
    per_case: list[VerificationCaseResult]


class Milestone6Report(BaseModel):
    model_config = ConfigDict(extra="forbid")
    benchmark_version: str
    V0_oracle_sanitization: dict[str, VerificationTierReport]
    V1_current_pipeline_sanitization: dict[str, VerificationTierReport]
    tier3_status: str
    residual_diagnostics: list[dict[str, Any]] = Field(default_factory=list)
    limitations: list[str]
    timestamp: str


def _utility_input(case, version: ArtifactVersion) -> UtilityVerificationInput:
    required = {field.field_name: field.expected_value for field in case.expected_utility_fields if field.required_or_optional.value == "REQUIRED"}
    optional = {field.field_name: field.expected_value for field in case.expected_utility_fields if field.required_or_optional.value == "OPTIONAL"}
    return UtilityVerificationInput(artifact_version=version, required_fields=required, optional_fields=optional)


def _utility_box(tier: BenchmarkTier, field_name: str) -> tuple[int, int, int, int] | None:
    fields = ["vendor", "invoice_date", "total_amount", "tax_amount", "expense_category"]
    if field_name not in fields:
        return None
    index = fields.index(field_name)
    if tier == BenchmarkTier.TIER1_CLEAN:
        return (70, 100 + index * 35, 350, 135 + index * 35)
    return (70, 115 + index * 32, 540, 150 + index * 32)


def _boxes_overlap(left, right, padding: int = 0) -> bool:
    if left is None or right is None:
        return False
    return not (left[2] + padding <= right[0] or right[2] <= left[0] - padding or left[3] + padding <= right[1] or right[3] <= left[1] - padding)


def _verify_tier(root: Path, tier: BenchmarkTier, mode: str, output_root: Path) -> VerificationTierReport:
    cases = BenchmarkLoader(root).load_by_tier(tier)
    blind_verifier = BlindPrivacyVerifier()
    utility_verifier = UtilityVerifier()
    coverage_verifier = CoverageVerifier()
    per_case: list[VerificationCaseResult] = []
    residuals = Counter()
    coverage_states = Counter()
    required_lost: list[str] = []
    utility_diagnostics: dict[str, dict[str, int]] = {}
    visually_preserved_ocr_missed: list[str] = []
    region_total = region_retained = 0
    blind_total = hard_zero_total = metadata_total = encoded_total = face_total = failures = unavailable = 0
    latency = Counter()
    for case in cases:
        source = root / case.image_ref
        source_version = _version(source, case.case_id)
        if mode == "oracle":
            plan = _oracle_plan(case)
            protected_ids = [action.region_id for action in plan.actions if action.region_id]
            preserved_ids = plan.skipped_preserve_ids
        else:
            result = DeterministicDetectionPipeline().run(DetectionInput(source, metadata=_metadata_for_case(root, case)))
            findings = {finding.id or finding.finding_id: finding for finding in result.findings}
            decisions = [RedactionDecision(id=f"pipeline_{key}", finding_id=key, action=DecisionAction.PROTECT, rationale="current pipeline verification input") for key in findings]
            plan = __import__("privacyproof.sanitization.planner", fromlist=["build_redaction_plan"]).build_redaction_plan(decisions, findings)
            protected_ids = [action.region_id for action in plan.actions if action.region_id]
            preserved_ids = plan.skipped_preserve_ids
        sanitized = sanitize_artifact(source, source_version, plan, output_root / case.case_id, metadata=_metadata_for_case(root, case))
        if sanitized.artifact_version is None or sanitized.output_path is None:
            failures += 1
            per_case.append(VerificationCaseResult(case_id=case.case_id, sanitization_mode=mode, blind_status=VerificationStatus.VERIFICATION_ERROR, blind_residual_count=0, hard_zero_residual_count=0, coverage_percentage=0.0, coverage_status={"ACTION_FAILED": 1}, task_utility_score=0.0, verification_error="sanitization did not produce an artifact"))
            continue
        metadata_path = Path(sanitized.output_path).with_suffix(".metadata.json")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8")) if metadata_path.exists() else {}
        started = perf_counter()
        blind = blind_verifier.verify(BlindVerificationInput(artifact_version=sanitized.artifact_version, sanitized_metadata=metadata))
        latency["blind"] += (perf_counter() - started) * 1000
        if blind.status == VerificationStatus.VERIFICATION_ERROR:
            failures += 1
        if blind.status == VerificationStatus.VERIFICATION_UNAVAILABLE:
            unavailable += 1
        blind_count = len(blind.findings)
        blind_total += blind_count
        for finding in blind.findings:
            residuals[finding.finding_type] += 1
            metadata_total += int("metadata" in (finding.evidence_ref or ""))
            encoded_total += int("qr" in (finding.evidence_ref or ""))
            face_total += int(finding.finding_type == "FACE")
        # The deterministic blind result has no original category confidence; hard-zero residuals are counted by known category labels.
        hard_zero = sum(finding.finding_type in {"NAME", "PHONE", "EMAIL", "EMPLOYEE_ID", "FACE", "QR_CODE", "DOCUMENT_METADATA", "EXIF_GPS"} for finding in blind.findings)
        hard_zero_total += hard_zero
        coverage_input = CoverageVerificationInput(original_finding_ids=[finding.ground_truth_id for finding in case.expected_pii], protected_finding_ids=protected_ids, preserved_finding_ids=preserved_ids, review_finding_ids=plan.unresolved_review_ids, failed_action_finding_ids=[action.region_id for action, execution in zip(plan.actions, sanitized.action_results) if execution.status != "succeeded" and action.region_id], sanitized_artifact_version=sanitized.artifact_version, residual_finding_ids=[])
        coverage = coverage_verifier.verify(coverage_input)
        for item in coverage.findings:
            coverage_states[item.coverage_status] += 1
        utility_started = perf_counter()
        utility = utility_verifier.verify(_utility_input(case, sanitized.artifact_version))
        latency["utility"] += (perf_counter() - utility_started) * 1000
        required_lost.extend(f"{case.case_id}:{field}" for field in utility.required_fields_lost)
        for utility_field in case.expected_utility_fields:
            if utility_field.required_or_optional.value != "REQUIRED":
                continue
            field_name = utility_field.field_name
            box = _utility_box(tier, field_name)
            retained = not any(_boxes_overlap(box, action.bbox, action.padding) for action in plan.actions)
            recovered = field_name not in utility.required_fields_lost
            stats = utility_diagnostics.setdefault(field_name, {"expected": 0, "region_retained": 0, "ocr_recovered": 0, "matched": 0})
            stats["expected"] += 1
            stats["region_retained"] += int(retained)
            stats["ocr_recovered"] += int(recovered)
            stats["matched"] += int(recovered)
            region_total += 1
            region_retained += int(retained)
            if retained and not recovered:
                visually_preserved_ocr_missed.append(f"{case.case_id}:{field_name}")
        per_case.append(VerificationCaseResult(case_id=case.case_id, sanitization_mode=mode, blind_status=blind.status, blind_residual_count=blind_count, hard_zero_residual_count=hard_zero, coverage_percentage=coverage.coverage_percentage, coverage_status=dict(Counter(item.coverage_status for item in coverage.findings)), task_utility_score=utility.task_utility_score, required_fields_lost=utility.required_fields_lost, verification_error=blind.error))
    return VerificationTierReport(cases_processed=len(cases), blind_residual_count=blind_total, hard_zero_residual_count=hard_zero_total, per_category_residuals=dict(residuals), metadata_leakage_count=metadata_total, encoded_leakage_count=encoded_total, face_residual_count=face_total, coverage_percentage=sum(item.coverage_percentage for item in per_case) / len(per_case) if per_case else 1.0, coverage_states=dict(coverage_states), task_utility_score=sum(item.task_utility_score for item in per_case) / len(per_case) if per_case else 1.0, required_fields_lost=required_lost, oracle_region_retention_score=region_retained / region_total if region_total else 1.0, utility_field_diagnostics=utility_diagnostics, visually_preserved_ocr_missed=visually_preserved_ocr_missed, verification_failures=failures, verification_unavailable=unavailable, latency_ms={key: round(value, 3) for key, value in latency.items()}, per_case=per_case)


def _residual_diagnostics(root: Path) -> list[dict[str, Any]]:
    # Final-run diagnostics are populated from fresh verification; historical residuals are reported in the completion summary.
    return []


def run_milestone6(root: Path = Path("data/benchmark_v1"), output_path: Path | None = None) -> Milestone6Report:
    root = Path(root)
    report = Milestone6Report(benchmark_version="benchmark_v1", V0_oracle_sanitization={tier.value: _verify_tier(root, tier, "oracle", Path("artifacts/sanitized/milestone6/V0") ) for tier in (BenchmarkTier.TIER1_CLEAN, BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL)}, V1_current_pipeline_sanitization={tier.value: _verify_tier(root, tier, "pipeline", Path("artifacts/sanitized/milestone6/V1") ) for tier in (BenchmarkTier.TIER1_CLEAN, BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL)}, tier3_status="qualitative_only_not_run", residual_diagnostics=_residual_diagnostics(root), limitations=["Blind verification uses fresh deterministic inspection of sanitized artifacts only.", "No independent VLM verification is enabled.", "Utility is OCR-based required-field recoverability, not final business utility.", "Residual metrics are detector-capability scoped and do not establish Privacy Closure."], timestamp=datetime.now(timezone.utc).isoformat())
    if output_path:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    report = run_milestone6(output_path=Path("artifacts/evaluation/milestone6_verification.json"))
    print(report.model_dump_json(indent=2))
