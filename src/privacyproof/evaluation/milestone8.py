from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkTier
from privacyproof.evaluation.milestone5 import _metadata_for_case
from privacyproof.graph.builder import build_privacy_graph


class CriticAttackCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    closure_status: str
    loop_count: int
    critic_under_count: int
    critic_over_count: int
    attack_attempts: int
    attack_successes: int
    attack_families_succeeded: list[str] = Field(default_factory=list)
    attack_only_findings: int = 0
    critic_only_findings: int = 0
    errors: list[dict[str, str]] = Field(default_factory=list)
    stagnation_warnings: list[str] = Field(default_factory=list)
    latency_by_stage: dict[str, float] = Field(default_factory=dict)
    attack_attributions: list[dict[str, Any]] = Field(default_factory=list)


class CriticAttackTier(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cases_processed: int
    achieved_count: int
    blocked_count: int
    average_loop_count: float
    maximum_loop_count: int
    critic_under_redaction_findings: int
    critic_over_redaction_findings: int
    attacks_attempted: int
    attacks_successful: int
    attack_only_findings: int
    critic_only_findings: int
    hard_zero_attack_recoveries: int
    remediation_success_count: int
    repeated_attack_finding_count: int
    stagnation_warning_count: int
    failure_counts: dict[str, int]
    latency_by_stage: dict[str, float]
    attack_only_findings: int = 0
    blind_and_attack_findings: int = 0
    attack_false_positives: int = 0
    attack_inconclusive: int = 0
    attack_only_hard_zero_findings: int = 0
    attack_only_findings_remediated: int = 0
    remediation_success_rate: float | None = None
    cases: list[CriticAttackCase]


class Milestone8Report(BaseModel):
    model_config = ConfigDict(extra="forbid")

    graph_version: str
    attack_families: list[str]
    G0_oracle: dict[str, CriticAttackTier]
    G1_current_pipeline: dict[str, CriticAttackTier]
    tier3_status: str
    tier3_qualitative_cases: int
    graph_visualization: str
    limitations: list[str]
    timestamp: str


def _run_tier(root: Path, tier: BenchmarkTier, oracle: bool) -> CriticAttackTier:
    loader = BenchmarkLoader(root)
    cases = loader.load_by_tier(tier)
    app = build_privacy_graph(checkpointer=False)
    rows: list[CriticAttackCase] = []
    totals = Counter()
    failures = Counter()
    latency = Counter()
    for case in cases:
        initial: dict[str, Any] = {"image_path": str(root / case.image_ref), "image_id": case.case_id, "metadata": _metadata_for_case(root, case), "oracle_mode": oracle}
        if oracle:
            initial["oracle_case"] = case
        result = app.invoke(initial, config={"recursion_limit": 100})
        privacy = result["privacy"]
        status = privacy.closure_status.value if hasattr(privacy.closure_status, "value") else str(privacy.closure_status)
        critic = result.get("critic_result")
        attacks = result.get("attack_results", [])
        success_families = [attack.attack_family for attack in attacks if attack.status.value == "ATTACK_SUCCESS"]
        current_version = privacy.artifact_versions[-1].version_id
        blind_findings = result.get("verification_result").findings if result.get("verification_result") else []
        attributions: list[dict[str, Any]] = []
        for attack in attacks:
            for finding in attack.findings:
                if not finding.success:
                    continue
                blind_equivalent = any(_attack_matches_blind(finding, blind) for blind in blind_findings)
                ground_truth_match = any(_attack_matches_truth(finding, truth) for truth in case.expected_pii)
                classification = "ALREADY_FOUND_BY_BLIND" if blind_equivalent else "ATTACK_ONLY" if ground_truth_match else "FALSE_POSITIVE"
                attributions.append({"artifact_version": current_version, "attack_family": attack.attack_family, "attack_variant": finding.attack_variant, "category": finding.category.value if finding.category else None, "recovered_evidence": finding.recovered_signal, "blind_equivalent": blind_equivalent, "ground_truth_match": ground_truth_match, "classification": classification})
        under = critic.under_redaction_count if critic else 0
        over = critic.over_redaction_count if critic else 0
        success_count = len(success_families)
        totals.update({"under": under, "over": over, "attempts": len(attacks), "success": success_count, "stagnation": len(result.get("stagnation_warnings", []))})
        for stage, value in privacy.latency_by_stage.items():
            latency[stage] += value
        for error in result.get("errors", []):
            failures[error.get("error_type", "unknown")] += 1
        rows.append(CriticAttackCase(case_id=case.case_id, closure_status=status, loop_count=privacy.loop_count, critic_under_count=under, critic_over_count=over, attack_attempts=len(attacks), attack_successes=success_count, attack_families_succeeded=success_families, errors=result.get("errors", []), stagnation_warnings=result.get("stagnation_warnings", []), latency_by_stage=privacy.latency_by_stage, attack_attributions=attributions))
    unique_attributions: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in rows:
        for item in row.attack_attributions:
            key = (item["artifact_version"], item["category"] or "UNKNOWN", _normalize_signal(item["recovered_evidence"]))
            unique_attributions.setdefault(key, item)
    attribution_counts = Counter(item["classification"] for item in unique_attributions.values())
    hard_zero_categories = {"NAME", "PHONE", "EMAIL", "EMPLOYEE_ID", "FACE", "QR_CODE", "DOCUMENT_METADATA", "EXIF_GPS"}
    return CriticAttackTier(cases_processed=len(rows), achieved_count=sum(row.closure_status == "ACHIEVED" for row in rows), blocked_count=sum(row.closure_status == "BLOCKED" for row in rows), average_loop_count=sum(row.loop_count for row in rows) / len(rows) if rows else 0.0, maximum_loop_count=max((row.loop_count for row in rows), default=0), critic_under_redaction_findings=totals["under"], critic_over_redaction_findings=totals["over"], attacks_attempted=totals["attempts"], attacks_successful=totals["success"], attack_only_findings=attribution_counts["ATTACK_ONLY"], critic_only_findings=0, hard_zero_attack_recoveries=sum(item["classification"] == "ATTACK_ONLY" and item["category"] in hard_zero_categories for item in unique_attributions.values()), remediation_success_count=0, repeated_attack_finding_count=max(0, sum(len(row.attack_attributions) for row in rows) - len(unique_attributions)), stagnation_warning_count=totals["stagnation"], failure_counts=dict(failures), latency_by_stage={key: round(value, 3) for key, value in latency.items()}, cases=rows, blind_and_attack_findings=attribution_counts["ALREADY_FOUND_BY_BLIND"], attack_false_positives=attribution_counts["FALSE_POSITIVE"], attack_inconclusive=0, attack_only_hard_zero_findings=sum(item["classification"] == "ATTACK_ONLY" and item["category"] in hard_zero_categories for item in unique_attributions.values()), attack_only_findings_remediated=0, remediation_success_rate=None)


def _attack_matches_blind(attack_finding, blind_finding) -> bool:
    if attack_finding.category is None:
        return False
    if attack_finding.artifact_version and blind_finding.artifact_version and attack_finding.artifact_version != blind_finding.artifact_version:
        return False
    return attack_finding.category.value == blind_finding.finding_type and attack_finding.recovered_signal.casefold() in (blind_finding.notable_notes + blind_finding.evidence_ref or "").casefold()


def _normalize_signal(value: str) -> str:
    return "".join(character.casefold() for character in value if character.isalnum())


def _attack_matches_truth(attack_finding, truth) -> bool:
    if attack_finding.category is None or attack_finding.category != truth.category:
        return False
    recovered = "".join(character for character in attack_finding.recovered_signal.casefold() if character.isalnum())
    expected = "".join(character for character in (truth.value or "").casefold() if character.isalnum())
    return bool(recovered and expected and (recovered == expected or recovered in expected or expected in recovered))


def run_milestone8(root: Path = Path("data/benchmark_v1"), output_path: Path | None = None) -> Milestone8Report:
    root = Path(root)
    graph_path = Path("artifacts/graph/milestone8_graph.mmd")
    graph_path.parent.mkdir(parents=True, exist_ok=True)
    graph_path.write_text("""flowchart TD
START --> ingest_image --> initialize_context
initialize_context --> detect_pii_deterministic --> fuse_evidence
initialize_context --> detect_pii_multimodal --> fuse_evidence
fuse_evidence --> contextual_reasoning --> policy_decision
policy_decision -->|PROTECT| build_redaction_plan --> sanitize_artifact
policy_decision -->|PRESERVE| preserve_artifact
policy_decision -->|REVIEW| review_escalation --> policy_decision
sanitize_artifact --> blind_privacy_verification
preserve_artifact --> blind_privacy_verification
blind_privacy_verification --> coverage_verification --> utility_verification --> bidirectional_critic --> adversarial_privacy_attack --> evaluate_closure
evaluate_closure -->|REMEDIATION_REQUIRED| corrective_policy_decision --> build_redaction_plan
evaluate_closure -->|ACHIEVED/BLOCKED| END
""")
    report = Milestone8Report(graph_version="langgraph-0.6.11", attack_families=["ocr_recovery", "qr_recovery", "metadata_recovery", "filename_recovery", "contextual_linkage"], G0_oracle={tier.value: _run_tier(root, tier, True) for tier in (BenchmarkTier.TIER1_CLEAN, BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL)}, G1_current_pipeline={tier.value: _run_tier(root, tier, False) for tier in (BenchmarkTier.TIER1_CLEAN, BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL)}, tier3_status="qualitative_only_not_run", tier3_qualitative_cases=len(BenchmarkLoader(root).load_by_tier(BenchmarkTier.TIER3_CHALLENGE)), graph_visualization=str(graph_path), limitations=["Attack families are deterministic evidence generators and never modify artifacts.", "Attack-only and critic-only matching requires later ground-truth comparison and is reported conservatively as zero in this first run.", "No optional VLM attacker was invoked.", "Closure remains deterministic and no release gate or certificate is implemented."], timestamp=datetime.now(timezone.utc).isoformat())
    if output_path:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    print(run_milestone8(output_path=Path("artifacts/evaluation/milestone8_critic_attack.json")).model_dump_json(indent=2))
