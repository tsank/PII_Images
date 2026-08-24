from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from privacyproof.benchmark.loader import BenchmarkLoader
from privacyproof.benchmark.models import BenchmarkTier
from privacyproof.evaluation.milestone5 import _metadata_for_case
from privacyproof.graph.builder import build_privacy_graph
from privacyproof.fusion.normalization import normalize_finding, normalize_value, normalize_phone, normalize_identifier


def _expected_normalized(category: str, value: str) -> str:
    if category == "PHONE":
        return normalize_phone(value)
    if category in {"EMPLOYEE_ID", "CARD", "CARD_NUMBER"}:
        return normalize_identifier(value)
    return normalize_value(value)


def run_realistic_diagnostic(root: Path = Path("data/benchmark_v1"), output_path: Path = Path("artifacts/evaluation/realistic_remediation_diagnostic.json")) -> dict[str, Any]:
    root = Path(root)
    case = BenchmarkLoader(root).load_by_tier(BenchmarkTier.TIER3_CHALLENGE)[0]
    result = build_privacy_graph(checkpointer=False).invoke({"image_path": str(root / case.image_ref), "image_id": case.case_id, "metadata": _metadata_for_case(root, case)}, config={"recursion_limit": 100})
    privacy = result["privacy"]
    actions = privacy.redaction_plan
    findings = privacy.raw_findings
    execution_results = {item.action_id: item for item in (result.get("sanitization_result").action_results if result.get("sanitization_result") else [])}
    matrix = []
    for expected in case.expected_pii:
        expected_id = expected.ground_truth_id
        expected_value = expected.value or expected.encoded_payload or ""
        matches = [finding for finding in findings if finding.category.value == expected.category.value and _expected_normalized(expected.category.value, expected_value) == normalize_finding(finding).normalized_value]
        finding = matches[0] if matches else None
        finding_id = finding.id or finding.finding_id if finding else None
        decision = next((item for item in privacy.decision_records if item.finding_id == finding_id), None)
        action = next((item for item in actions if item.region_id == finding_id), None)
        matrix.append({"occurrence_id": expected_id, "expected_category": expected.category.value, "present_in_image": True, "discovered": finding is not None, "detector_source": finding.detector_name if finding else None, "localized": bool(finding and finding.bbox), "bbox": finding.bbox if finding else None, "decision": decision.action.value if decision else None, "action": action.id if action else None, "sanitized": bool(action and execution_results.get(action.id or "") and execution_results[action.id or ""].status == "succeeded"), "blind_verifier_found": any(item.finding_type == expected.category.value for item in privacy.blind_verification_findings), "attack_found": any(item.category and item.category.value == expected.category.value for item in privacy.attack_findings), "notes": "runtime occurrence geometry unavailable in manifest" if finding and not finding.bbox else "DETECTOR_MISS" if not finding else ""})
    diagnostic = {
        "case_id": case.case_id,
        "detected_occurrence_count": len(findings),
        "localized_occurrence_count": sum(finding.bbox is not None for finding in findings),
        "protect_count": sum(decision.action.value == "PROTECT" for decision in privacy.decision_records),
        "actions_planned": len(actions),
        "actions_executed": sum(item.status == "succeeded" for item in result.get("sanitization_result").action_results) if result.get("sanitization_result") else 0,
        "protect_without_localization": [decision.finding_id for decision in privacy.decision_records if decision.action.value == "PROTECT" and not any(action.region_id == decision.finding_id for action in actions)],
        "blind_residual_count": len(privacy.blind_verification_findings),
        "hard_zero_residual_count": sum(finding.finding_type in {"PHONE", "EMAIL", "EMPLOYEE_ID", "NAME", "FACE", "QR_CODE"} for finding in privacy.blind_verification_findings),
        "coverage": result.get("coverage_result").coverage_percentage if result.get("coverage_result") else None,
        "remediation_iterations": privacy.loop_count,
        "no_progress_events": [error for error in result.get("errors", []) if error.get("error_type") == "no_progress"],
        "final_closure": str(result.get("closure_result").status if result.get("closure_result") else privacy.closure_status),
        "capabilities": {"signature_detector": False, "name_detector": False, "card_detector": False, "qr_detector": True, "handwriting": "deterministic OCR only"},
        "occurrence_matrix": matrix,
        "findings": [{"finding_id": finding.id or finding.finding_id, "category": finding.category.value, "source": finding.source.value, "confidence": finding.confidence, "bbox": finding.bbox, "geometry_present": finding.bbox is not None, "normalized_value": finding.text_excerpt, "geometry_source": finding.detector_name, "geometry_valid": finding.bbox is not None and finding.bbox[2] > finding.bbox[0] and finding.bbox[3] > finding.bbox[1], "decisions": [{"decision_id": decision.id, "action": decision.action.value} for decision in privacy.decision_records if decision.finding_id == (finding.id or finding.finding_id)], "actions": [{"action_id": action.id, "bbox": action.bbox, "status": execution_results.get(action.id or "").status if execution_results.get(action.id or "") else "planned"} for action in actions if action.region_id == (finding.id or finding.finding_id)]} for finding in findings],
        "lineage": [{"version_id": version.version_id, "hash": version.asset_hash or version.hash, "parent_version_id": version.parent_version_id} for version in privacy.artifact_versions],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(diagnostic, indent=2) + "\n", encoding="utf-8")
    return diagnostic


if __name__ == "__main__":
    print(json.dumps(run_realistic_diagnostic(), indent=2))