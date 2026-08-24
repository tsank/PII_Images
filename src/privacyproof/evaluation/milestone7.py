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
from privacyproof.evaluation.milestone5 import _metadata_for_case
from privacyproof.graph.builder import build_privacy_graph


class GraphCaseResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    status: str
    closure_status: str
    loop_count: int
    errors: list[dict[str, str]] = Field(default_factory=list)
    closure_failure_reasons: list[str] = Field(default_factory=list)
    stagnation_warnings: list[str] = Field(default_factory=list)
    lineage_length: int = 0
    latency_by_stage: dict[str, float] = Field(default_factory=dict)


class GraphTierReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cases_processed: int
    achieved_count: int
    blocked_count: int
    remediation_required_count: int
    average_loop_count: float
    maximum_loop_count: int
    node_execution_counts: dict[str, int]
    failure_counts: dict[str, int]
    provider_fallback_count: int
    stagnation_warning_count: int
    latency_ms: dict[str, float]
    cases: list[GraphCaseResult]


class Milestone7Report(BaseModel):
    model_config = ConfigDict(extra="forbid")

    langgraph_version: str
    graph_topology: list[str]
    G0_oracle: dict[str, GraphTierReport]
    G1_current_pipeline: dict[str, GraphTierReport]
    graph_visualization: str
    limitations: list[str]
    timestamp: str


def _run_tier(root: Path, tier: BenchmarkTier, oracle: bool) -> GraphTierReport:
    loader = BenchmarkLoader(root)
    cases = loader.load_by_tier(tier)
    app = build_privacy_graph(checkpointer=False)
    case_results: list[GraphCaseResult] = []
    node_counts = Counter()
    failures = Counter()
    providers = 0
    stagnation = 0
    total_latency = Counter()
    for case in cases:
        initial: dict[str, Any] = {"image_path": str(root / case.image_ref), "image_id": case.case_id, "metadata": _metadata_for_case(root, case), "oracle_mode": oracle}
        if oracle:
            initial["oracle_case"] = case
        started = perf_counter()
        try:
            result = app.invoke(initial, config={"recursion_limit": 100})
            privacy = result["privacy"]
            closure = privacy.closure_status.value if hasattr(privacy.closure_status, "value") else str(privacy.closure_status)
            errors = result.get("errors", [])
            status = "completed" if closure in {"ACHIEVED", "BLOCKED"} else closure
            for stage in privacy.latency_by_stage:
                node_counts[stage] += 1
                total_latency[stage] += privacy.latency_by_stage[stage]
            providers += int(result.get("provider_status") == "unavailable")
            stagnation += len(result.get("stagnation_warnings", []))
            closure_result = result.get("closure_result")
            case_results.append(GraphCaseResult(case_id=case.case_id, status=status, closure_status=closure, loop_count=privacy.loop_count, errors=errors, closure_failure_reasons=closure_result.reasons if closure_result else [], stagnation_warnings=result.get("stagnation_warnings", []), lineage_length=len(privacy.artifact_lineage), latency_by_stage=privacy.latency_by_stage))
            for error in errors:
                failures[error.get("error_type", "unknown")] += 1
        except Exception as exc:
            failures["graph_error"] += 1
            case_results.append(GraphCaseResult(case_id=case.case_id, status="graph_error", closure_status="BLOCKED", loop_count=0, errors=[{"stage": "graph", "error_type": type(exc).__name__, "message": str(exc)}]))
        total_latency["total"] += (perf_counter() - started) * 1000
    achieved = sum(item.closure_status == "ACHIEVED" for item in case_results)
    blocked = sum(item.closure_status == "BLOCKED" for item in case_results)
    remediation = sum(item.closure_status == "REMEDIATION_REQUIRED" for item in case_results)
    return GraphTierReport(cases_processed=len(cases), achieved_count=achieved, blocked_count=blocked, remediation_required_count=remediation, average_loop_count=sum(item.loop_count for item in case_results) / len(case_results) if case_results else 0.0, maximum_loop_count=max((item.loop_count for item in case_results), default=0), node_execution_counts=dict(node_counts), failure_counts=dict(failures), provider_fallback_count=providers, stagnation_warning_count=stagnation, latency_ms={key: round(value, 3) for key, value in total_latency.items()}, cases=case_results)


def run_milestone7(root: Path = Path("data/benchmark_v1"), output_path: Path | None = None) -> Milestone7Report:
    root = Path(root)
    topology = ["START -> ingest_image -> initialize_context", "discovery -> fusion -> contextual_reasoning -> policy_decision", "policy_decision -> PROTECT/PRESERVE/REVIEW", "resolved -> blind_privacy_verification -> coverage_verification -> utility_verification -> evaluate_closure", "REMEDIATION_REQUIRED -> corrective_policy_decision -> corrective_redaction -> reverify_privacy"]
    report = Milestone7Report(langgraph_version="0.6.11", graph_topology=topology, G0_oracle={tier.value: _run_tier(root, tier, True) for tier in (BenchmarkTier.TIER1_CLEAN, BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL)}, G1_current_pipeline={tier.value: _run_tier(root, tier, False) for tier in (BenchmarkTier.TIER1_CLEAN, BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL)}, graph_visualization="artifacts/graph/milestone7_graph.mmd", limitations=["VLM remains optional; unavailable providers preserve deterministic evidence.", "Contextual reasoning is a structured no-op until later semantic components are approved.", "Corrective remediation reuses existing policy decisions and is bounded; no critic or attack evidence is present.", "Closure is deterministic and stops at ACHIEVED/BLOCKED; no release gate or certificate is implemented."], timestamp=datetime.now(timezone.utc).isoformat())
    if output_path:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    report = run_milestone7(output_path=Path("artifacts/evaluation/milestone7_langgraph_closure.json"))
    Path("artifacts/graph").mkdir(parents=True, exist_ok=True)
    Path("artifacts/graph/milestone7_graph.mmd").write_text("""flowchart TD
    START --> ingest_image --> initialize_context
    initialize_context --> detect_pii_deterministic
    initialize_context --> detect_pii_multimodal
    detect_pii_deterministic --> fuse_evidence
    detect_pii_multimodal --> fuse_evidence
    fuse_evidence --> contextual_reasoning --> policy_decision
    policy_decision -->|PROTECT| build_redaction_plan --> sanitize_artifact
    policy_decision -->|PRESERVE| preserve_artifact
    policy_decision -->|REVIEW| review_escalation --> policy_decision
    sanitize_artifact --> blind_privacy_verification
    preserve_artifact --> blind_privacy_verification
    blind_privacy_verification --> coverage_verification --> utility_verification --> evaluate_closure
    evaluate_closure -->|REMEDIATION_REQUIRED| corrective_policy_decision --> corrective_redaction --> reverify_privacy --> coverage_verification
    evaluate_closure -->|ACHIEVED/BLOCKED| END
    """)
    print(report.model_dump_json(indent=2))
