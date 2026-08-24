from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from privacyproof.benchmark.models import GroundTruthPII, MetricResult
from privacyproof.domain.enums import PIIType
from privacyproof.domain.models import PIIFinding
from .matching import match_findings


@dataclass(frozen=True)
class CaseEvaluation:
    case_id: str
    true_positive: int
    false_positive: int
    false_negative: int
    missed_findings: list[GroundTruthPII]
    false_positive_findings: list[PIIFinding]
    matched_findings: list[tuple[PIIFinding, GroundTruthPII]]


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def evaluate_case(case_id: str, findings: list[PIIFinding], ground_truth: list[GroundTruthPII]) -> CaseEvaluation:
    matched, false_positives, false_negatives = match_findings(findings, ground_truth)
    return CaseEvaluation(case_id, len(matched), len(false_positives), len(false_negatives), false_negatives, false_positives, matched)


def summarize_evaluations(evaluations: list[CaseEvaluation]) -> tuple[MetricResult, dict[str, MetricResult], dict[str, int]]:
    tp = sum(item.true_positive for item in evaluations)
    fp = sum(item.false_positive for item in evaluations)
    fn = sum(item.false_negative for item in evaluations)
    overall = MetricResult(
        true_positive=tp,
        false_positive=fp,
        false_negative=fn,
        precision=_ratio(tp, tp + fp),
        recall=_ratio(tp, tp + fn),
        false_negative_rate=_ratio(fn, tp + fn),
        false_positive_rate=None,
        residual_pii_rate=_ratio(fn, tp + fn),
        severity_weighted_privacy_risk=sum(finding.severity for item in evaluations for finding in item.missed_findings),
    )
    categories: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    for item in evaluations:
        for _, truth in item.matched_findings:
            categories[truth.category.value]["tp"] += 1
        for finding in item.false_positive_findings:
            categories[finding.category.value]["fp"] += 1
        for truth in item.missed_findings:
            categories[truth.category.value]["fn"] += 1
    per_category: dict[str, MetricResult] = {}
    for category, counts in sorted(categories.items()):
        per_category[category] = MetricResult(
            true_positive=counts["tp"],
            false_positive=counts["fp"],
            false_negative=counts["fn"],
            precision=_ratio(counts["tp"], counts["tp"] + counts["fp"]),
            recall=_ratio(counts["tp"], counts["tp"] + counts["fn"]),
            false_negative_rate=_ratio(counts["fn"], counts["tp"] + counts["fn"]),
            false_positive_rate=None,
            residual_pii_rate=_ratio(counts["fn"], counts["tp"] + counts["fn"]),
            severity_weighted_privacy_risk=counts["fn"],
        )
    hard_zero_misses = {
        category: sum(1 for item in evaluations for finding in item.missed_findings if finding.category.value == category and finding.hard_zero_expected)
        for category in sorted({finding.category.value for item in evaluations for finding in item.missed_findings if finding.hard_zero_expected})
    }
    return overall, per_category, hard_zero_misses
