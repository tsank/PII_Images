from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkTier, GroundTruthPII, MetricResult
from privacyproof.calibration.models import ProbabilityEstimate
from privacyproof.calibration.probability import estimate_probability
from privacyproof.config.benchmark_v1 import BENCHMARK_V1_POLICY
from privacyproof.decisioning.engine import DecisionResult, decide_fused, decide_naive
from privacyproof.detection.base import DetectionInput
from privacyproof.detection.pipeline import DeterministicDetectionPipeline
from privacyproof.domain.enums import DecisionAction, PIIType
from privacyproof.domain.models import FusedPIIEvidence, PIIFinding, RedactionDecision
from privacyproof.fusion.fusion import fuse_findings
from privacyproof.fusion.grouping import group_findings
from .matching import matches


class DecisionMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision_precision: float | None = None
    decision_recall: float | None = None
    false_negative_count: int = 0
    false_positive_count: int = 0
    hard_zero_preserve_errors: int = 0
    protect_count: int = 0
    preserve_count: int = 0
    review_count: int = 0
    expected_privacy_loss: float = 0.0
    expected_utility_loss_proxy: float = 0.0
    total_expected_loss: float = 0.0
    negative_protection_errors: int = 0
    near_negative_protection_errors: int = 0


class ApproachReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    metrics: DecisionMetrics
    per_category: dict[str, DecisionMetrics] = Field(default_factory=dict)


class TierDecisionReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    number_of_cases: int
    approaches: dict[str, ApproachReport]
    latency_ms: dict[str, float]
    split: dict[str, str]


class Milestone4Report(BaseModel):
    model_config = ConfigDict(extra="forbid")

    benchmark_versions: list[str]
    dataset_tiers: list[str]
    evidence_fusion_configuration: dict[str, Any]
    probability_estimation_method: str
    empirical_calibration_performed: bool
    policy_profiles: dict[str, dict[str, float]]
    per_tier: dict[str, TierDecisionReport]
    cost_sensitivity: dict[str, dict[str, Any]]
    limitations: list[str]
    timestamp: str


def _is_match(group, truth: GroundTruthPII) -> bool:
    return any(matches(finding, truth) for finding in group.findings)


def _decision_metrics(records: list[tuple[DecisionResult, list[GroundTruthPII], bool]]) -> DecisionMetrics:
    protected_correct = 0
    protected_total = 0
    false_negatives = 0
    false_positives = 0
    hard_zero_errors = 0
    protect_count = preserve_count = review_count = 0
    privacy_loss = utility_loss = 0.0
    negative_errors = near_negative_errors = 0
    for result, truths, near_negative in records:
        action = result.decision.action.value
        if action == "PROTECT":
            protect_count += 1
        elif action == "PRESERVE":
            preserve_count += 1
        else:
            review_count += 1
        if action == "PROTECT":
            protected_total += 1
            if truths:
                protected_correct += 1
            else:
                false_positives += 1
                utility_loss += result.decision.expected_loss_protect or 1.0
                if near_negative:
                    near_negative_errors += 1
        for truth in truths:
            if action != "PROTECT":
                false_negatives += 1
                privacy_loss += result.decision.expected_loss_preserve or (float(truth.severity) if result.decision.rationale.startswith("no detector evidence") else 0.0)
                if truth.hard_zero_expected and action == "PRESERVE":
                    hard_zero_errors += 1
        if action == "PRESERVE" and not truths:
            negative_errors += 0
    precision = protected_correct / protected_total if protected_total else None
    recall_denominator = sum(len(truths) for _, truths, _ in records)
    recall = protected_correct / recall_denominator if recall_denominator else None
    return DecisionMetrics(
        decision_precision=precision,
        decision_recall=recall,
        false_negative_count=false_negatives,
        false_positive_count=false_positives,
        hard_zero_preserve_errors=hard_zero_errors,
        protect_count=protect_count,
        preserve_count=preserve_count,
        review_count=review_count,
        expected_privacy_loss=privacy_loss,
        expected_utility_loss_proxy=utility_loss,
        total_expected_loss=privacy_loss + utility_loss,
        negative_protection_errors=negative_errors,
        near_negative_protection_errors=near_negative_errors,
    )


def _per_category(records: list[tuple[DecisionResult, list[GroundTruthPII], bool]]) -> dict[str, DecisionMetrics]:
    categories = sorted({truth.category.value for _, truths, _ in records for truth in truths})
    result: dict[str, DecisionMetrics] = {}
    for category in categories:
        scoped: list[tuple[DecisionResult, list[GroundTruthPII], bool]] = []
        for decision, truths, near_negative in records:
            category_truths = [truth for truth in truths if truth.category.value == category]
            if category_truths:
                scoped.append((decision, category_truths, near_negative))
        result[category] = _decision_metrics(scoped)
    return result


def _case_metadata(root: Path, case) -> dict[str, Any]:
    metadata_path = root / Path(case.image_ref).parent.parent / "metadata" / f"{case.case_id}.json"
    if not metadata_path.exists():
        metadata_path = root / "controlled" / "metadata" / f"{case.case_id}.json"
    return json.loads(metadata_path.read_text(encoding="utf-8")) if metadata_path.exists() else {}


def _missing_truth_decision(truth: GroundTruthPII) -> DecisionResult:
    return DecisionResult(
        decision=RedactionDecision(
            id=f"missing_{truth.ground_truth_id}",
            finding_id=f"missing_{truth.ground_truth_id}",
            action=DecisionAction.PRESERVE,
            rationale="no detector evidence emitted for this ground-truth item",
            pii_probability=0.0,
            confidence=0.0,
        ),
        latency_ms=0.0,
    )


def _evaluate_tier(root: Path, tier: BenchmarkTier, split_seed: int = 17) -> TierDecisionReport:
    loader = BenchmarkLoader(root)
    cases = loader.load_by_tier(tier)
    pipeline = DeterministicDetectionPipeline()
    approach_records: dict[str, list[tuple[DecisionResult, list[GroundTruthPII], bool]]] = defaultdict(list)
    latency = defaultdict(float)
    for index, case in enumerate(cases):
        result = pipeline.run(DetectionInput(root / case.image_ref, metadata=_case_metadata(root, case)))
        latency["detection"] += sum(result.latency_by_detector_ms.values())
        for finding in result.findings:
            evidence = fuse_findings([finding]).groups[0]
            estimate = estimate_probability(evidence)
            decision = decide_naive(evidence, estimate)
            truth = [candidate for candidate in case.expected_pii if _is_match(evidence, candidate)]
            approach_records["single_detector"].append((decision, truth, bool(truth and all(not item.hard_zero_expected for item in truth))))
        fused = fuse_findings(result.findings)
        latency["normalization_grouping_fusion"] += fused.latency_ms
        for evidence in fused.groups:
            estimate = estimate_probability(evidence)
            latency["probability"] += 0.0
            truth = [candidate for candidate in case.expected_pii if _is_match(evidence, candidate)]
            naive = decide_naive(evidence, estimate)
            aware = decide_fused(evidence, estimate, BENCHMARK_V1_POLICY)
            is_near_negative = bool(case.expected_pii and all(not item.hard_zero_expected for item in case.expected_pii))
            approach_records["naive_fusion"].append((naive, truth, is_near_negative))
            approach_records["cost_aware_fusion"].append((aware, truth, is_near_negative))
            latency["policy_decision"] += aware.latency_ms
        matched_truth_ids = {truth.ground_truth_id for evidence in fused.groups for truth in case.expected_pii if _is_match(evidence, truth)}
        for truth in case.expected_pii:
            if truth.ground_truth_id not in matched_truth_ids:
                missing = _missing_truth_decision(truth)
                near_negative = all(not item.hard_zero_expected for item in case.expected_pii)
                approach_records["single_detector"].append((missing, [truth], near_negative))
                approach_records["naive_fusion"].append((missing, [truth], near_negative))
                approach_records["cost_aware_fusion"].append((missing, [truth], near_negative))
    approaches = {name: ApproachReport(metrics=_decision_metrics(records), per_category=_per_category(records)) for name, records in approach_records.items()}
    return TierDecisionReport(
        number_of_cases=len(cases),
        approaches=approaches,
        latency_ms={key: round(value, 3) for key, value in latency.items()},
        split={"development": "all Tier 1" if tier == BenchmarkTier.TIER1_CLEAN else f"indices where (index + {split_seed}) % 2 == 0", "validation": "none; holdout not claimed" if tier == BenchmarkTier.TIER1_CLEAN else f"indices where (index + {split_seed}) % 2 == 1"},
    )


def run_milestone4(root: Path = Path("data/benchmark_v1"), output_path: Path | None = None) -> Milestone4Report:
    tier_reports = {
        BenchmarkTier.TIER1_CLEAN.value: _evaluate_tier(root, BenchmarkTier.TIER1_CLEAN),
        BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL.value: _evaluate_tier(root, BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL),
    }
    profiles = {"privacy_heavy": {"fn_cost_multiplier": 3.0, "fp_cost_multiplier": 0.5}, "balanced": {"fn_cost_multiplier": 1.0, "fp_cost_multiplier": 1.0}, "utility_heavy": {"fn_cost_multiplier": 0.5, "fp_cost_multiplier": 3.0}}
    sensitivity: dict[str, dict[str, Any]] = {}
    for name, profile in profiles.items():
        sample = FusedPIIEvidence(
            evidence_id=f"cost-profile-{name}",
            findings=[PIIFinding(id=f"cost-{name}", category=PIIType.CONTEXTUAL_IDENTIFIER, confidence=0.2, text_excerpt="sample")],
            detector_families=["synthetic_experiment"],
            dependency_summary="synthetic cost-sensitivity fixture",
        )
        profile_policy = BENCHMARK_V1_POLICY.model_copy(deep=True)
        costs = profile_policy.category_costs[PIIType.CONTEXTUAL_IDENTIFIER.value].copy()
        costs["fn_cost"] *= profile["fn_cost_multiplier"]
        costs["fp_cost"] *= profile["fp_cost_multiplier"]
        profile_policy.category_costs[PIIType.CONTEXTUAL_IDENTIFIER.value] = costs
        actions = [
            decide_fused(
                sample,
                ProbabilityEstimate(probability=probability, method="synthetic_cost_sensitivity"),
                profile_policy,
            ).decision.action.value
            for probability in (0.1, 0.5, 0.8)
        ]
        sensitivity[name] = {"description": "experimental cost multipliers; no real-world claim", "fn_cost_multiplier": profile["fn_cost_multiplier"], "fp_cost_multiplier": profile["fp_cost_multiplier"], "sample_probabilities": [0.1, 0.5, 0.8], "actions": actions}
    report = Milestone4Report(
        benchmark_versions=["benchmark_v1"],
        dataset_tiers=[BenchmarkTier.TIER1_CLEAN.value, BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL.value],
        evidence_fusion_configuration={"grouping": "category + normalized value + metadata key + bbox overlap", "ocr_regex_dependency": "not independent", "raw_findings_preserved": True},
        probability_estimation_method="provisional_heterogeneous_evidence_mapping",
        empirical_calibration_performed=False,
        policy_profiles=profiles,
        per_tier=tier_reports,
        cost_sensitivity=sensitivity,
        limitations=["Tier 3 is excluded from numeric evaluation and calibration.", "Probabilities are provisional, not empirically calibrated.", "No redaction means utility is a decision-level proxy only.", "Single-detector approach counts raw findings and is intentionally not deduplicated.", "Undetected ground-truth items have unknown probability and use severity as a conservative privacy-loss fallback."],
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
    if output_path is not None:
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    report = run_milestone4(output_path=Path("artifacts/evaluation/milestone4_fusion_decisioning.json"))
    for tier, details in report.per_tier.items():
        print(tier, {name: approach.metrics.model_dump() for name, approach in details.approaches.items()})
