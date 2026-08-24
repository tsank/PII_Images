from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkTier, GroundTruthPII, SourceChannel
from privacyproof.domain.enums import ArtifactType, DecisionAction, FindingSource, PIIType
from privacyproof.domain.models import ArtifactVersion, PIIFinding, RedactionDecision
from privacyproof.detection.base import DetectionInput
from privacyproof.detection.pipeline import DeterministicDetectionPipeline
from privacyproof.sanitization.actions import action_for_finding
from privacyproof.sanitization.executor import SanitizationResult, sanitize_artifact
from privacyproof.sanitization.lineage import sha256_file
from privacyproof.sanitization.planner import RedactionPlan, build_redaction_plan


class SanitizationEvaluation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cases_processed: int
    planned_actions: int
    executed_actions: int
    failed_actions: int
    skipped_actions: int
    action_type_counts: dict[str, int]
    artifact_versions_created: int
    metadata_sanitization_successes: int
    qr_neutralization_successes: int
    face_mask_successes: int
    signature_mask_successes: int
    filename_sanitization_successes: int
    utility_retention_proxy: float | None
    over_redaction_overlaps: list[dict[str, Any]] = Field(default_factory=list)
    latency_ms: float
    limitations: list[str] = Field(default_factory=list)


class Milestone5Report(BaseModel):
    model_config = ConfigDict(extra="forbid")
    benchmark_version: str
    S0_oracle: dict[str, SanitizationEvaluation]
    S1_current_pipeline: dict[str, SanitizationEvaluation]
    timestamp: str


def _version(image_path: Path, case_id: str) -> ArtifactVersion:
    digest = sha256_file(image_path)
    return ArtifactVersion(version_id=f"{case_id}-original", artifact_ref=str(image_path), artifact_type=ArtifactType.ORIGINAL, asset_hash=digest, hash=digest, created_by_stage="ingest_image", reason="benchmark source")


def _oracle_plan(case) -> RedactionPlan:
    decisions: list[RedactionDecision] = []
    findings: dict[str, PIIFinding] = {}
    for truth in case.expected_pii:
        if truth.benchmark_action_expectation.value == "PRESERVE" or (truth.direct_or_contextual == "contextual" and not truth.hard_zero_expected) or (truth.category in {PIIType.QUASI_IDENTIFIER, PIIType.CONTEXTUAL_IDENTIFIER} and not truth.hard_zero_expected) or (truth.category == PIIType.QR_CODE and not truth.hard_zero_expected):
            decisions.append(RedactionDecision(id=f"oracle_decision_{truth.ground_truth_id}", finding_id=truth.ground_truth_id, action=DecisionAction.PRESERVE, rationale="oracle evaluation preserves non-sensitive or contextual benchmark item"))
            continue
        source = FindingSource.METADATA if truth.source_channel in {SourceChannel.METADATA, SourceChannel.FILENAME} else FindingSource.DETERMINISTIC_DETECTOR
        finding = PIIFinding(id=truth.ground_truth_id, category=truth.category, confidence=1.0, source=source, detector_name="oracle_ground_truth", evidence_type=source.value if source.value in {"METADATA", "DETERMINISTIC_DETECTOR"} else "DETERMINISTIC_DETECTOR", bbox=truth.bbox, metadata_key=truth.metadata_key, text_excerpt=truth.value, raw_evidence_ref="filename" if truth.source_channel == SourceChannel.FILENAME else None)
        findings[truth.ground_truth_id] = finding
        decisions.append(RedactionDecision(id=f"oracle_decision_{truth.ground_truth_id}", finding_id=truth.ground_truth_id, action=DecisionAction.PROTECT, rationale="oracle evaluation action from exact benchmark ground truth"))
    return build_redaction_plan(decisions, findings)


def _metadata_for_case(root: Path, case) -> dict[str, Any]:
    path = root / Path(case.image_ref).parent.parent / "metadata" / f"{case.case_id}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _evaluate(root: Path, tier: BenchmarkTier, mode: str, output_dir: Path) -> SanitizationEvaluation:
    loader = BenchmarkLoader(root)
    cases = loader.load_by_tier(tier)
    pipeline = DeterministicDetectionPipeline()
    totals = Counter()
    overlaps: list[dict[str, Any]] = []
    utility_weight = utility_retained = 0.0
    artifact_versions = 0
    successes = Counter()
    started = perf_counter()
    for case in cases:
        image_path = root / case.image_ref
        source_version = _version(image_path, case.case_id)
        if mode == "oracle":
            plan = _oracle_plan(case)
        else:
            result = pipeline.run(DetectionInput(image_path, metadata=_metadata_for_case(root, case)))
            findings = {finding.id or finding.finding_id: finding for finding in result.findings}
            decisions = [RedactionDecision(id=f"pipeline_{finding.id or finding.finding_id}", finding_id=finding.id or finding.finding_id, action=DecisionAction.PROTECT, rationale="current deterministic decision input") for finding in result.findings]
            plan = build_redaction_plan(decisions, findings)
        totals["planned"] += len(plan.actions)
        for action in plan.actions:
            totals[action.action_type] += 1
            for utility in case.expected_utility_fields:
                utility_weight += utility.weight
                if action.bbox and utility.source_location and utility.source_location == action.region_id:
                    overlaps.append({"case_id": case.case_id, "action_id": action.id, "utility_field": utility.field_name})
                else:
                    utility_retained += utility.weight
        result = sanitize_artifact(image_path, source_version, plan, output_dir / case.case_id, metadata=_metadata_for_case(root, case))
        totals["executed"] += sum(item.status == "succeeded" for item in result.action_results)
        totals["failed"] += sum(item.status == "failed" or item.status == "invalid" for item in result.action_results)
        totals["skipped"] += len(plan.unresolved_review_ids) + len(plan.skipped_preserve_ids)
        if result.artifact_version:
            artifact_versions += 1
        results_by_type = {action_type: [item for item in result.action_results if item.action_type == action_type] for action_type in {action.action_type for action in plan.actions}}
        for action_type, items in results_by_type.items():
            if items and all(item.status == "succeeded" for item in items):
                successes[action_type] += 1
    return SanitizationEvaluation(
        cases_processed=len(cases), planned_actions=totals["planned"], executed_actions=totals["executed"], failed_actions=totals["failed"], skipped_actions=totals["skipped"], action_type_counts={key: value for key, value in totals.items() if key not in {"planned", "executed", "failed", "skipped"}}, artifact_versions_created=artifact_versions, metadata_sanitization_successes=successes["strip_metadata"], qr_neutralization_successes=successes["neutralize_code"], face_mask_successes=successes["mask_face"], signature_mask_successes=successes["mask_signature"], filename_sanitization_successes=successes["sanitize_filename"], utility_retention_proxy=(utility_retained / utility_weight if utility_weight else None), over_redaction_overlaps=overlaps, latency_ms=(perf_counter() - started) * 1000, limitations=["S0 uses exact benchmark truth to isolate executor behavior.", "S1 reflects current deterministic discovery limitations.", "No independent post-redaction verification is performed."])


def run_milestone5(root: Path = Path("data/benchmark_v1"), output_path: Path | None = None) -> Milestone5Report:
    root = Path(root)
    output_base = Path("artifacts/sanitized/milestone5")
    report = Milestone5Report(benchmark_version="benchmark_v1", S0_oracle={"TIER1_CLEAN": _evaluate(root, BenchmarkTier.TIER1_CLEAN, "oracle", output_base / "S0"), "TIER2_CONTROLLED_ADVERSARIAL": _evaluate(root, BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL, "oracle", output_base / "S0")}, S1_current_pipeline={"TIER1_CLEAN": _evaluate(root, BenchmarkTier.TIER1_CLEAN, "pipeline", output_base / "S1"), "TIER2_CONTROLLED_ADVERSARIAL": _evaluate(root, BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL, "pipeline", output_base / "S1")}, timestamp=datetime.now(timezone.utc).isoformat())
    if output_path:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    report = run_milestone5(output_path=Path("artifacts/evaluation/milestone5_sanitization.json"))
    print(report.model_dump_json(indent=2))
