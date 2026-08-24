from __future__ import annotations

import json
import os
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkTier, GroundTruthPII
from privacyproof.calibration.probability import estimate_probability
from privacyproof.config.benchmark_v1 import BENCHMARK_V1_POLICY
from privacyproof.config.runtime import has_vlm_credentials, live_vlm_requested, load_vlm_config, should_run_live_vlm
from privacyproof.decisioning.engine import decide_fused
from privacyproof.detection.base import DetectionInput
from privacyproof.detection.pipeline import DeterministicDetectionPipeline
from privacyproof.domain.enums import DecisionAction
from privacyproof.fusion.fusion import fuse_findings
from privacyproof.multimodal.discovery import VLMDiscovery
from privacyproof.multimodal.openai_provider import OpenAIMultimodalProvider
from privacyproof.multimodal.prompts import PROMPT_VERSION
from .matching import match_findings, matches


class DiscoveryMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")
    true_positive: int = 0
    false_positive: int = 0
    false_negative: int = 0
    precision: float | None = None
    recall: float | None = None
    false_negative_rate: float | None = None
    hard_zero_misses: dict[str, int] = Field(default_factory=dict)
    per_category_recall: dict[str, float | None] = Field(default_factory=dict)


class ApproachResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str = "available"
    metrics: DiscoveryMetrics | None = None
    latency_ms: float = 0.0
    protect_count: int = 0
    preserve_count: int = 0
    review_count: int = 0
    api_request_count: int = 0
    cache_hits: int = 0
    usage: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    fallback_to_d0: bool = False
    input_finding_count: int = 0


class TierComparison(BaseModel):
    model_config = ConfigDict(extra="forbid")
    number_of_cases: int
    d0_deterministic: ApproachResult
    d1_vlm_only: ApproachResult
    d2_fused_cost_aware: ApproachResult
    per_category_comparison: dict[str, dict[str, float | None]] = Field(default_factory=dict)


class Milestone45Report(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: str
    model: str
    prompt_version: str
    benchmark_tiers: list[str]
    tier2: TierComparison
    tier3_status: str
    tier3_qualitative_report: str
    cache_directory: str
    limitations: list[str]
    timestamp: str


class Tier3FindingSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: str
    status: str
    findings: list[dict[str, Any]] = Field(default_factory=list)
    likely_missed_channels: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
    error: str | None = None


def _metrics(findings, truth: list[GroundTruthPII]) -> DiscoveryMetrics:
    matched, false_positives, false_negatives = match_findings(findings, truth)
    categories = sorted({item.category.value for item in truth})
    per_category: dict[str, float | None] = {}
    hard_zero: dict[str, int] = defaultdict(int)
    for category in categories:
        expected = [item for item in truth if item.category.value == category]
        found = sum(1 for _, item in matched if item.category.value == category)
        per_category[category] = found / len(expected) if expected else None
    for item in false_negatives:
        if item.hard_zero_expected:
            hard_zero[item.category.value] += 1
    tp = len(matched)
    fp = len(false_positives)
    fn = len(false_negatives)
    return DiscoveryMetrics(
        true_positive=tp,
        false_positive=fp,
        false_negative=fn,
        precision=tp / (tp + fp) if tp + fp else None,
        recall=tp / (tp + fn) if tp + fn else None,
        false_negative_rate=fn / (tp + fn) if tp + fn else None,
        hard_zero_misses=dict(sorted(hard_zero.items())),
        per_category_recall=per_category,
    )


def _metadata(root: Path, case) -> dict[str, Any]:
    metadata_path = root / Path(case.image_ref).parent.parent / "metadata" / f"{case.case_id}.json"
    return json.loads(metadata_path.read_text(encoding="utf-8")) if metadata_path.exists() else {}


def _case_d0(root: Path, case, pipeline: DeterministicDetectionPipeline):
    result = pipeline.run(DetectionInput(root / case.image_ref, metadata=_metadata(root, case)))
    return result.findings, sum(result.latency_by_detector_ms.values())


def _decision_counts(groups, truth_by_group, *, policy=True):
    counts = {"protect": 0, "preserve": 0, "review": 0}
    predicted: list = []
    for group, truth in zip(groups, truth_by_group):
        estimate = estimate_probability(group)
        decision = decide_fused(group, estimate, BENCHMARK_V1_POLICY).decision if policy else None
        if decision is not None:
            counts[decision.action.value.lower()] += 1
            if decision.action == DecisionAction.PROTECT:
                predicted.extend(group.findings)
    return counts, predicted


def run_tier3_qualitative(root: Path, discoverer: VLMDiscovery | None, *, force_refresh: bool = False) -> list[Tier3FindingSummary]:
    loader = BenchmarkLoader(root)
    cases = loader.load_by_tier(BenchmarkTier.TIER3_CHALLENGE)
    summaries: list[Tier3FindingSummary] = []
    if discoverer is None:
        return [Tier3FindingSummary(case_id=case.case_id, status="unavailable", error="VLM credentials are not configured") for case in cases]
    for case in cases:
        started = perf_counter()
        try:
            findings, _ = discoverer.discover(root / case.image_ref, force_refresh=force_refresh)
            summaries.append(Tier3FindingSummary(case_id=case.case_id, status="available", findings=[finding.model_dump(mode="json") for finding in findings], likely_missed_channels=["exact metadata interpretation", "partially obscured text"], latency_ms=(perf_counter() - started) * 1000))
        except Exception as exc:
            summaries.append(Tier3FindingSummary(case_id=case.case_id, status="error", error=str(exc), latency_ms=(perf_counter() - started) * 1000))
    return summaries


def run_milestone45(root: Path = Path("data/benchmark_v1"), output_path: Path | None = None, discoverer: VLMDiscovery | None = None, *, force_refresh: bool = False) -> Milestone45Report:
    root = Path(root)
    config = load_vlm_config()
    loader = BenchmarkLoader(root)
    cases = loader.load_by_tier(BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL)
    max_cases = int(os.getenv("PRIVACYPROOF_MAX_CASES", "0"))
    if max_cases > 0:
        cases = cases[:max_cases]
    pipeline = DeterministicDetectionPipeline()
    d0_findings: list = []
    d1_findings: list = []
    d2_findings: list = []
    d0_latency = d1_latency = d2_latency = 0.0
    d1_requests = d1_cache_hits = 0
    d1_usage: dict[str, Any] = {}
    d2_counts = {"protect": 0, "preserve": 0, "review": 0}
    d2_records: list[tuple[list, list[GroundTruthPII]]] = []
    d0_records: list[tuple[list, list[GroundTruthPII]]] = []
    d1_records: list[tuple[list, list[GroundTruthPII]]] = []
    vlm_status = "available" if discoverer is not None else ("unavailable" if live_vlm_requested() else "not_run")
    vlm_error: str | None = None
    vlm_success = discoverer is not None
    for case in cases:
        deterministic, latency = _case_d0(root, case, pipeline)
        d0_findings.extend(deterministic)
        d0_latency += latency
        d0_records.append((deterministic, case.expected_pii))
        multimodal = []
        if discoverer is not None:
            started = perf_counter()
            try:
                multimodal, request = discoverer.discover(root / case.image_ref, force_refresh=force_refresh)
                d1_findings.extend(multimodal)
                d1_latency += (perf_counter() - started) * 1000
                d1_requests += request.request_count
                d1_cache_hits += int(request.cache_hit)
                d1_usage.update(request.usage)
            except Exception as exc:
                d1_latency += (perf_counter() - started) * 1000
                vlm_success = False
                vlm_status = "provider_error"
                vlm_error = f"{type(exc).__name__}: {exc}"
            d1_records.append((multimodal, case.expected_pii))
        fused_input = deterministic + multimodal
        fused = fuse_findings(fused_input)
        d2_latency += fused.latency_ms
        matched_truth_ids: set[str] = set()
        for group in fused.groups:
            estimate = estimate_probability(group)
            decision = decide_fused(group, estimate, BENCHMARK_V1_POLICY)
            d2_counts[decision.decision.action.value.lower()] += 1
            protected_findings = group.findings if decision.decision.action == DecisionAction.PROTECT else []
            d2_findings.extend(protected_findings)
            truth = [item for item in case.expected_pii if any(matches(finding, item) for finding in group.findings)]
            matched_truth_ids.update(item.ground_truth_id for item in truth)
            d2_records.append((protected_findings, truth))
        for truth in case.expected_pii:
            if truth.ground_truth_id not in matched_truth_ids:
                d2_records.append(([], [truth]))
    d0_all = _metrics(d0_findings, [truth for case in cases for truth in case.expected_pii])
    d1_all = _metrics(d1_findings, [truth for case in cases for truth in case.expected_pii]) if vlm_success else None
    d2_all = _metrics(d2_findings, [truth for case in cases for truth in case.expected_pii])
    d1_categories = d1_all.per_category_recall if d1_all is not None else {}
    d1_result = ApproachResult(status=vlm_status, metrics=d1_all, latency_ms=round(d1_latency, 3), api_request_count=d1_requests, cache_hits=d1_cache_hits, usage=d1_usage, error=vlm_error or (None if discoverer is not None else "VLM provider not requested") )
    tier = TierComparison(
        number_of_cases=len(cases),
        d0_deterministic=ApproachResult(metrics=d0_all, latency_ms=round(d0_latency, 3), protect_count=sum(len(f) for f, _ in d0_records), input_finding_count=len(d0_findings)),
        d1_vlm_only=d1_result.model_copy(update={"input_finding_count": len(d1_findings)}),
        d2_fused_cost_aware=ApproachResult(status=vlm_status if discoverer is not None else "fallback_d0", metrics=d2_all, latency_ms=round(d2_latency + d1_latency, 3), protect_count=d2_counts["protect"], preserve_count=d2_counts["preserve"], review_count=d2_counts["review"], api_request_count=d1_requests, cache_hits=d1_cache_hits, usage=d1_usage, error=vlm_error, fallback_to_d0=discoverer is None or not vlm_success, input_finding_count=len(d0_findings) + len(d1_findings)),
        per_category_comparison={category: {"D0": d0_all.per_category_recall.get(category), "D1": d1_categories.get(category), "D2": d2_all.per_category_recall.get(category)} for category in sorted(set(d0_all.per_category_recall) | set(d1_categories) | set(d2_all.per_category_recall))},
    )
    report = Milestone45Report(provider=discoverer.provider_name if discoverer else "openai (not invoked)", model=discoverer.model if discoverer else config.model, prompt_version=PROMPT_VERSION, benchmark_tiers=[BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL.value], tier2=tier, tier3_status="qualitative_only", tier3_qualitative_report="artifacts/evaluation/milestone45_tier3_qualitative.json", cache_directory="artifacts/cache/vlm", limitations=["Live VLM calls are opt-in and were not performed when credentials are unavailable.", "VLM confidence is raw evidence, not calibrated P(PII).", "Tier 3 is qualitative only and excluded from numeric metrics.", "D2 uses existing provisional probability and policy logic; no new calibration was performed."], timestamp=datetime.now(timezone.utc).isoformat())
    if output_path is not None:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return report


def build_live_discoverer() -> VLMDiscovery | None:
    load_vlm_config()
    if not should_run_live_vlm():
        return None
    if not has_vlm_credentials():
        return None
    return VLMDiscovery(OpenAIMultimodalProvider())


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--force-refresh", action="store_true")
    args = parser.parse_args()
    discoverer = build_live_discoverer()
    report = run_milestone45(output_path=Path("artifacts/evaluation/milestone45_multimodal_comparison.json"), discoverer=discoverer, force_refresh=args.force_refresh)
    qualitative = run_tier3_qualitative(Path("data/benchmark_v1"), discoverer, force_refresh=args.force_refresh)
    Path("artifacts/evaluation/milestone45_tier3_qualitative.json").write_text(json.dumps([item.model_dump(mode="json") for item in qualitative], indent=2) + "\n", encoding="utf-8")
    print(report.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
