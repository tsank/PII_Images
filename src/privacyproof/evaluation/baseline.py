from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkSet, BenchmarkTier, MetricResult
from privacyproof.detection.base import DetectionInput
from privacyproof.detection.pipeline import DeterministicDetectionPipeline
from .metrics import CaseEvaluation, evaluate_case, summarize_evaluations


class BaselineCaseResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    metrics: MetricResult
    missed_ground_truth_ids: list[str] = Field(default_factory=list)
    false_positive_finding_ids: list[str] = Field(default_factory=list)
    detectors_with_findings: dict[str, int] = Field(default_factory=dict)


class BaselineReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    benchmark_version: str
    number_of_cases: int = Field(ge=0)
    detectors_used: list[str]
    detector_versions: dict[str, str]
    overall_metrics: MetricResult
    per_category_metrics: dict[str, MetricResult]
    hard_zero_misses: dict[str, int]
    per_case_results: list[BaselineCaseResult]
    latency_by_detector: dict[str, float]
    false_positives_on_no_pii_cases: int = Field(ge=0)
    false_positives_on_near_negative_cases: int = Field(ge=0)
    no_pii_case_count: int = Field(ge=0)
    near_negative_case_count: int = Field(ge=0)
    limitations: list[str]
    timestamp: str


def run_baseline(benchmark_root: Path, output_path: Path | None = None) -> BaselineReport:
    benchmark_root = Path(benchmark_root)
    loader = BenchmarkLoader(benchmark_root)
    cases = loader.load_by_tier(BenchmarkTier.TIER1_CLEAN)
    pipeline = DeterministicDetectionPipeline()
    evaluations: list[CaseEvaluation] = []
    case_results: list[BaselineCaseResult] = []
    latency_totals: dict[str, float] = defaultdict(float)
    no_pii_fp = 0
    near_negative_fp = 0
    no_pii_count = 0
    near_negative_count = 0

    for case in cases:
        metadata_path = benchmark_root / "controlled" / "metadata" / f"{case.case_id}.json"
        metadata = json.loads(metadata_path.read_text(encoding="utf-8")) if metadata_path.exists() else {}
        result = pipeline.run(DetectionInput(benchmark_root / case.image_ref, metadata=metadata))
        evaluation = evaluate_case(case.case_id, result.findings, case.expected_pii)
        evaluations.append(evaluation)
        for detector_name, elapsed in result.latency_by_detector_ms.items():
            latency_totals[detector_name] += elapsed
        if not case.expected_pii:
            no_pii_count += 1
            no_pii_fp += evaluation.false_positive
        if case.expected_pii and all(not finding.hard_zero_expected for finding in case.expected_pii):
            near_negative_count += 1
            near_negative_fp += evaluation.false_positive
        case_results.append(BaselineCaseResult(
            case_id=case.case_id,
            metrics=MetricResult(true_positive=evaluation.true_positive, false_positive=evaluation.false_positive, false_negative=evaluation.false_negative),
            missed_ground_truth_ids=[finding.ground_truth_id for finding in evaluation.missed_findings],
            false_positive_finding_ids=[finding.id or finding.finding_id for finding in evaluation.false_positive_findings],
            detectors_with_findings={name: len(findings) for name, findings in result.findings_by_detector.items()},
        ))

    overall, per_category, hard_zero_misses = summarize_evaluations(evaluations)
    report = BaselineReport(
        benchmark_version="benchmark_v1",
        number_of_cases=len(cases),
        detectors_used=["tesseract", "opencv_qr", "metadata_inspector", "filename_inspector", "opencv_haar_face", "deterministic_patterns"],
        detector_versions={"tesseract": "1", "opencv_qr": "1", "metadata_inspector": "1", "filename_inspector": "1", "opencv_haar_face": "1", "deterministic_patterns": "1"},
        overall_metrics=overall,
        per_category_metrics=per_category,
        hard_zero_misses=hard_zero_misses,
        per_case_results=case_results,
        latency_by_detector={name: round(value, 3) for name, value in latency_totals.items()},
        false_positives_on_no_pii_cases=no_pii_fp,
        false_positives_on_near_negative_cases=near_negative_fp,
        no_pii_case_count=no_pii_count,
        near_negative_case_count=near_negative_count,
        limitations=[
            "OCR depends on the local Tesseract binary and may miss small or handwritten text.",
            "Names, contextual linkage, reflections, and general hidden content are not classified deterministically.",
            "Face detection reports regions only; it does not recognize identities.",
            "Region-level false-positive rate and true-negative counts are not reported because the benchmark has no defined negative-unit denominator.",
            "Detectors preserve raw confidence; PII probability calibration is deferred.",
        ],
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
    if output_path is not None:
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return report


def main() -> None:
    root = Path("data/benchmark_v1")
    output = Path("artifacts/evaluation/milestone3_deterministic_baseline.json")
    report = run_baseline(root, output)
    metrics = report.overall_metrics
    print(f"cases={report.number_of_cases} precision={metrics.precision} recall={metrics.recall} false_negative_rate={metrics.false_negative_rate}")
    print(f"hard_zero_misses={report.hard_zero_misses}")
    print(f"false_positives_no_pii={report.false_positives_on_no_pii_cases} false_positives_near_negative={report.false_positives_on_near_negative_cases}")
    print(f"report={output}")


if __name__ == "__main__":
    main()
