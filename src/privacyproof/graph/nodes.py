from __future__ import annotations

import json
from pathlib import Path
from time import perf_counter
from typing import Any

from PIL import Image

from privacyproof.benchmark.models import SourceChannel
from privacyproof.calibration.probability import estimate_probability
from privacyproof.closure.evaluator import evaluate_closure
from privacyproof.closure.history import append_history
from privacyproof.closure.models import ClosureInput
from privacyproof.closure.models import CapabilityAssessment
from privacyproof.config.benchmark_v1 import BENCHMARK_V1_POLICY
from privacyproof.decisioning.engine import decide_fused
from privacyproof.detection.base import DetectionInput
from privacyproof.detection.pipeline import DeterministicDetectionPipeline
from privacyproof.domain.enums import ArtifactType, DecisionAction, EvidenceType, FindingSource, PIIType
from privacyproof.domain.models import ArtifactVersion, PIIFinding, PrivacyState, RedactionDecision
from privacyproof.evaluation.milestone5 import _metadata_for_case, _oracle_plan, _version
from privacyproof.fusion.fusion import fuse_findings
from privacyproof.multimodal.discovery import VLMDiscovery
from privacyproof.sanitization.executor import sanitize_artifact
from privacyproof.sanitization.planner import build_redaction_plan
from privacyproof.verification.blind import BlindPrivacyVerifier
from privacyproof.verification.coverage import CoverageVerifier
from privacyproof.verification.models import BlindVerificationInput, CoverageVerificationInput, UtilityVerificationInput, VerificationStatus
from privacyproof.verification.utility import UtilityVerifier
from privacyproof.critic.evaluator import evaluate_critic
from privacyproof.attack.base import AttackInput
from privacyproof.attack.contextual_attack import ContextualPrivacyAttack
from privacyproof.attack.evaluator import AttackSuite
from privacyproof.attack.filename_attack import FilenamePrivacyAttack
from privacyproof.attack.metadata_attack import MetadataPrivacyAttack
from privacyproof.attack.ocr_attack import OCRPrivacyAttack
from privacyproof.attack.qr_attack import QRPrivacyAttack
from .errors import add_error
from .state import GraphState


def _with_privacy(state: GraphState, **updates: Any) -> dict:
    state["privacy"] = state["privacy"].model_copy(update=updates)
    return {"privacy": state["privacy"]}


def _record_stage(state: GraphState, name: str, started: float) -> dict:
    latency = dict(state["privacy"].latency_by_stage)
    latency[name] = (perf_counter() - started) * 1000
    return {"privacy": state["privacy"].model_copy(update={"current_stage": name, "latency_by_stage": latency})}


def ingest_image(state: GraphState) -> dict:
    started = perf_counter()
    path = Path(state["image_path"])
    if not path.is_file():
        return add_error(state, "ingest_image", "detection_error", "image artifact does not exist")
    version = _version(path, state.get("image_id", path.stem))
    privacy = PrivacyState(image_id=state.get("image_id", path.stem), task_profile_id="expense_claim_verification", policy_version=BENCHMARK_V1_POLICY.version, benchmark_or_production_profile="benchmark", current_stage="ingest_image", artifact_versions=[version], artifact_lineage=[version.version_id], max_loop_count=BENCHMARK_V1_POLICY.max_remediation_loops)
    latency = {"ingest_image": (perf_counter() - started) * 1000}
    return {"privacy": privacy.model_copy(update={"latency_by_stage": latency}), "errors": [], "review_iterations": 0, "stagnation_warnings": []}


def initialize_context(state: GraphState) -> dict:
    started = perf_counter()
    return {**_with_privacy(state, policy_version=BENCHMARK_V1_POLICY.version, current_stage="initialize_context"), "policy": BENCHMARK_V1_POLICY, "metadata": state.get("metadata", {}), **_record_stage(state, "initialize_context", started)}


def _oracle_findings(case) -> list[PIIFinding]:
    findings: list[PIIFinding] = []
    for truth in case.expected_pii:
        source = FindingSource.METADATA if truth.source_channel in {SourceChannel.METADATA, SourceChannel.FILENAME} else FindingSource.DETERMINISTIC_DETECTOR
        confidence = 0.0 if truth.direct_or_contextual == "contextual" or (truth.category in {PIIType.QUASI_IDENTIFIER, PIIType.CONTEXTUAL_IDENTIFIER, PIIType.QR_CODE} and not truth.hard_zero_expected) else 1.0
        findings.append(PIIFinding(id=truth.ground_truth_id, category=truth.category, confidence=confidence, source=source, detector_name="oracle_evaluation_adapter", evidence_type=EvidenceType.METADATA if source == FindingSource.METADATA else EvidenceType.DETERMINISTIC_DETECTOR, bbox=truth.bbox, metadata_key=truth.metadata_key, text_excerpt=truth.value, raw_evidence_ref="filename" if truth.source_channel == SourceChannel.FILENAME else None))
    return findings


def detect_pii_deterministic(state: GraphState) -> dict:
    started = perf_counter()
    try:
        if state.get("oracle_mode") and state.get("oracle_case") is not None:
            findings = _oracle_findings(state["oracle_case"])
        else:
            findings = DeterministicDetectionPipeline().run(DetectionInput(Path(state["image_path"]), metadata=state.get("metadata", {}))).findings
        original_finding_ids = state.get("original_finding_ids") or [finding.id or finding.finding_id for finding in findings]
        width = Image.open(state["image_path"]).width
        complex_image = width >= 1000
        assessments = [CapabilityAssessment(capability=name, status="AVAILABLE", reason="deterministic detector executed") for name in ("structured_text", "face", "encoded_qr", "metadata")]
        assessments.extend(CapabilityAssessment(capability=name, status="PARTIAL", reason="deterministic pipeline has no semantic detector") for name in ("handwriting", "names", "signatures", "badge_identity", "contextual_identity", "small_background_text"))
        low_evidence = complex_image and len(findings) < 2
        return {"original_finding_ids": original_finding_ids, "escalation_required": complex_image, "escalation_reasons": [reason for reason, active in (("dense_or_large_image", complex_image), ("suspiciously_low_finding_count", low_evidence)) if active], "capability_assessments": assessments, **_with_privacy(state, raw_findings=list(state["privacy"].raw_findings) + findings, current_stage="detect_pii_deterministic"), **_record_stage(state, "detect_pii_deterministic", started)}
    except Exception as exc:
        return {**add_error(state, "detect_pii_deterministic", "detection_error", str(exc)), **_record_stage(state, "detect_pii_deterministic", started)}


def detect_pii_multimodal(state: GraphState, discoverer: VLMDiscovery | None = None) -> dict:
    started = perf_counter()
    if not state.get("escalation_required"):
        return {"provider_status": "unavailable", "vlm_findings": [], **_record_stage(state, "detect_pii_multimodal", started)}
    if discoverer is None:
        assessments = [item.model_copy(update={"status": "UNAVAILABLE", "reason": "selective escalation requested but no provider configured"}) if item.capability in {"handwriting", "names", "signatures", "badge_identity", "contextual_identity", "small_background_text"} else item for item in state.get("capability_assessments", [])]
        return {"provider_status": "unavailable", "capability_assessments": assessments, **_record_stage(state, "detect_pii_multimodal", started)}
    try:
        findings, request = discoverer.discover(Path(state["image_path"]))
        assessments = [item.model_copy(update={"status": "AVAILABLE", "source": "vlm", "reason": "structured multimodal escalation executed"}) if item.capability in {"handwriting", "names", "signatures", "badge_identity", "contextual_identity", "small_background_text"} else item for item in state.get("capability_assessments", [])]
        return {"provider_status": "available", "provider_error": None, "vlm_findings": findings, "vlm_request": request, "vlm_discoverer": discoverer, "capability_assessments": assessments, **_record_stage(state, "detect_pii_multimodal", started)}
    except Exception as exc:
        return {"provider_status": "provider_error", "provider_error": str(exc), "vlm_findings": [], **add_error(state, "detect_pii_multimodal", "provider_error", str(exc)), **_record_stage(state, "detect_pii_multimodal", started)}


def fuse_evidence(state: GraphState) -> dict:
    started = perf_counter()
    findings = list(state["privacy"].raw_findings) + list(state.get("vlm_findings", []))
    result = fuse_findings(findings)
    return {"fused_evidence": result.groups, **_with_privacy(state, current_stage="fuse_evidence"), **_record_stage(state, "fuse_evidence", started)}


def contextual_reasoning(state: GraphState) -> dict:
    started = perf_counter()
    return {**_with_privacy(state, contextual_findings=[] , current_stage="contextual_reasoning"), **_record_stage(state, "contextual_reasoning", started)}


def policy_decision(state: GraphState) -> dict:
    started = perf_counter()
    decisions: list[RedactionDecision] = []
    for evidence in state.get("fused_evidence", []):
        if not evidence.findings:
            continue
        estimate = estimate_probability(evidence)
        result = decide_fused(evidence, estimate, BENCHMARK_V1_POLICY)
        for finding in evidence.findings:
            finding_id = finding.id or finding.finding_id
            decisions.append(result.decision.model_copy(update={"finding_id": finding_id, "id": f"{result.decision.id}:{finding_id}"}))
    return {**_with_privacy(state, decision_records=decisions, current_stage="policy_decision"), **_record_stage(state, "policy_decision", started)}


def review_escalation(state: GraphState) -> dict:
    iterations = state.get("review_iterations", 0) + 1
    return {"review_iterations": iterations, **_with_privacy(state, current_stage="review_escalation")}


def build_redaction_plan_node(state: GraphState) -> dict:
    started = perf_counter()
    findings = {finding.id or finding.finding_id: finding for finding in state["privacy"].raw_findings}
    try:
        plan = build_redaction_plan(state["privacy"].decision_records, findings)
        return {"current_plan": plan, **_with_privacy(state, redaction_plan=plan.actions, current_stage="build_redaction_plan"), **_record_stage(state, "build_redaction_plan", started)}
    except Exception as exc:
        return {**add_error(state, "build_redaction_plan", "planning_error", str(exc)), **_record_stage(state, "build_redaction_plan", started)}


def sanitize_artifact_node(state: GraphState) -> dict:
    started = perf_counter()
    versions = state["privacy"].artifact_versions
    current = versions[-1]
    try:
        image_action_types = {"mask_region", "mask_face", "mask_signature", "neutralize_code"}
        plan = state.get("current_plan")
        if plan and plan.unplannable_protect_ids:
            return {"no_progress": True, **add_error(state, "sanitize_artifact", "protect_unlocalized", ",".join(plan.unplannable_protect_ids)), **_record_stage(state, "sanitize_artifact", started)}
        result = sanitize_artifact(Path(current.artifact_ref or state["image_path"]), current, plan, Path("artifacts/sanitized/milestone7") / state["privacy"].image_id / f"loop-{state['privacy'].loop_count}" , metadata=state.get("metadata", {}))
        if result.artifact_version is None:
            return {**add_error(state, "sanitize_artifact", "sanitization_error", "sanitizer did not create artifact version"), **_record_stage(state, "sanitize_artifact", started)}
        has_image_action = bool(plan and any(action.action_type in image_action_types for action in plan.actions))
        if has_image_action and result.artifact_version.asset_hash == current.asset_hash:
            unchanged = result.model_copy(update={"output_path": None, "artifact_version": None})
            return {"no_progress": True, "sanitization_result": unchanged, **add_error(state, "sanitize_artifact", "no_progress", "sanitization produced unchanged artifact hash"), **_record_stage(state, "sanitize_artifact", started)}
        executed_action_finding_ids = list(state.get("executed_action_finding_ids", []))
        executed_action_finding_ids.extend(action.region_id for action in plan.actions if action.region_id and any(item.action_id == action.id and item.status == "succeeded" for item in result.action_results))
        return {"sanitization_result": result, "executed_action_finding_ids": list(dict.fromkeys(executed_action_finding_ids)), **_with_privacy(state, artifact_versions=versions + [result.artifact_version], artifact_lineage=state["privacy"].artifact_lineage + [result.artifact_version.version_id], current_stage="sanitize_artifact"), **_record_stage(state, "sanitize_artifact", started)}
    except Exception as exc:
        return {**add_error(state, "sanitize_artifact", "sanitization_error", str(exc)), **_record_stage(state, "sanitize_artifact", started)}


def preserve_artifact(state: GraphState) -> dict:
    return {**_with_privacy(state, current_stage="preserve_artifact")}


def blind_privacy_verification(state: GraphState) -> dict:
    started = perf_counter()
    try:
        version = state["privacy"].artifact_versions[-1]
        metadata_path = Path(version.artifact_ref or "").with_suffix(".metadata.json")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8")) if metadata_path.exists() else {}
        result = BlindPrivacyVerifier().verify(BlindVerificationInput(artifact_version=version, sanitized_metadata=metadata))
        if state.get("escalation_required") and state.get("vlm_discoverer"):
            vlm_findings, request = state["vlm_discoverer"].verify(Path(version.artifact_ref or ""))
            result.findings.extend(BlindPrivacyVerifier._finding(finding, "vlm-verification", version.version_id) for finding in vlm_findings)
            result.latency_by_verifier_ms["blind_vlm"] = request.latency_ms
        return {"verification_result": result, **_with_privacy(state, blind_verification_findings=result.findings, current_stage="blind_privacy_verification"), **_record_stage(state, "blind_privacy_verification", started)}
    except Exception as exc:
        return {**add_error(state, "blind_privacy_verification", "verification_error", str(exc)), **_record_stage(state, "blind_privacy_verification", started)}


def coverage_verification(state: GraphState) -> dict:
    started = perf_counter()
    original_ids = state.get("original_finding_ids") or [finding.id or finding.finding_id for finding in state["privacy"].raw_findings]
    actions = state["privacy"].redaction_plan
    protected_ids = state.get("executed_action_finding_ids", [])
    result = CoverageVerifier().verify(CoverageVerificationInput(original_finding_ids=original_ids, protected_finding_ids=protected_ids, preserved_finding_ids=[decision.finding_id for decision in state["privacy"].decision_records if decision.action == DecisionAction.PRESERVE], review_finding_ids=[decision.finding_id for decision in state["privacy"].decision_records if decision.action == DecisionAction.REVIEW], failed_action_finding_ids=[action.region_id for action in actions if action.region_id and state.get("sanitization_result") and any(item.action_id == action.id and item.status != "succeeded" for item in state["sanitization_result"].action_results)], sanitized_artifact_version=state["privacy"].artifact_versions[-1], residual_finding_ids=[]))
    return {"coverage_result": result, **_with_privacy(state, coverage_verification_findings=result.findings, current_stage="coverage_verification"), **_record_stage(state, "coverage_verification", started)}


def utility_verification(state: GraphState) -> dict:
    started = perf_counter()
    case = state.get("oracle_case")
    fields = case.expected_utility_fields if case is not None else []
    version = state["privacy"].artifact_versions[-1]
    result = UtilityVerifier().verify(UtilityVerificationInput(artifact_version=version, required_fields={field.field_name: field.expected_value for field in fields if field.required_or_optional.value == "REQUIRED"}, optional_fields={field.field_name: field.expected_value for field in fields if field.required_or_optional.value == "OPTIONAL"}))
    return {"utility_result": result, **_with_privacy(state, utility_findings=result.findings, current_stage="utility_verification"), **_record_stage(state, "utility_verification", started)}


def bidirectional_critic(state: GraphState) -> dict:
    started = perf_counter()
    case = state.get("oracle_case")
    utility_fields = case.expected_utility_fields if case is not None else []
    result = evaluate_critic(state.get("verification_result").findings if state.get("verification_result") else [], state.get("coverage_result").findings if state.get("coverage_result") else [], state.get("utility_result").findings if state.get("utility_result") else [], state["privacy"].redaction_plan, utility_fields)
    return {"critic_result": result, **_with_privacy(state, critic_findings=result.findings, current_stage="bidirectional_critic"), **_record_stage(state, "bidirectional_critic", started)}


def adversarial_privacy_attack(state: GraphState) -> dict:
    started = perf_counter()
    version = state["privacy"].artifact_versions[-1]
    metadata_path = Path(version.artifact_ref or "").with_suffix(".metadata.json")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8")) if metadata_path.exists() else {}
    suite = AttackSuite([OCRPrivacyAttack(), QRPrivacyAttack(), MetadataPrivacyAttack(), FilenamePrivacyAttack(), ContextualPrivacyAttack()])
    results = suite.run(AttackInput(Path(version.artifact_ref or ""), metadata=metadata))
    artifact_version = version.version_id
    for attack_result in results:
        for finding in attack_result.findings:
            finding.artifact_version = artifact_version
    return {"attack_results": results, **_with_privacy(state, attack_findings=[finding for result in results for finding in result.findings], current_stage="adversarial_privacy_attack"), **_record_stage(state, "adversarial_privacy_attack", started)}


def evaluate_closure_node(state: GraphState) -> dict:
    started = perf_counter()
    blind = state.get("verification_result")
    coverage = state.get("coverage_result")
    utility = state.get("utility_result")
    residual_count = len(blind.findings) if blind is not None else 0
    hard_zero = sum(item.finding_type in {"NAME", "PHONE", "EMAIL", "EMPLOYEE_ID", "FACE", "QR_CODE", "DOCUMENT_METADATA", "EXIF_GPS"} for item in blind.findings) if blind is not None else 0
    errors = state.get("errors", [])
    critic = state.get("critic_result")
    attacks = state.get("attack_results", [])
    attack_successes = sum(1 for result in attacks if result.status.value == "ATTACK_SUCCESS" and any(finding.category and finding.category.value in {"NAME", "PHONE", "EMAIL", "EMPLOYEE_ID", "FACE", "QR_CODE", "DOCUMENT_METADATA", "EXIF_GPS"} for finding in result.findings))
    mandatory = list(BENCHMARK_V1_POLICY.mandatory_capabilities)
    if state.get("escalation_required"):
        mandatory.extend(["handwriting", "names", "signatures", "badge_identity", "contextual_identity"])
    closure = evaluate_closure(ClosureInput(residual_count=residual_count, hard_zero_residual_count=hard_zero, coverage_percentage=coverage.coverage_percentage if coverage else 0.0, coverage_states={item.coverage_status: sum(other.coverage_status == item.coverage_status for other in coverage.findings) for item in coverage.findings} if coverage else {}, utility_score=utility.task_utility_score if utility else None, utility_threshold=0.0, unresolved_reviews=len(state["privacy"].decision_records) if any(decision.action == DecisionAction.REVIEW for decision in state["privacy"].decision_records) else 0, verifier_error=any(error["stage"] in {"blind_privacy_verification", "coverage_verification", "utility_verification"} for error in errors), critic_under_count=critic.under_redaction_count if critic else 0, critic_over_count=critic.over_redaction_count if critic else 0, attack_success_count=attack_successes, no_progress=state.get("no_progress", False), loop_count=state["privacy"].loop_count, max_loop_count=state["privacy"].max_loop_count, capabilities=state.get("capability_assessments", []), mandatory_capabilities=mandatory))
    coverage_status = {status: sum(other.coverage_status == status for other in coverage.findings) for status in {other.coverage_status for other in coverage.findings}} if coverage else {}
    history_update = append_history(state, status=closure.status, reason=closure.reason, reason_codes=closure.reason_codes, residual_count=residual_count, hard_zero_residual_count=hard_zero, coverage_status=coverage_status, utility_score=utility.task_utility_score if utility else None, decisions=[decision.action.value for decision in state["privacy"].decision_records], corrective_actions=[action.action_type for action in state["privacy"].redaction_plan], critic_under_count=critic.under_redaction_count if critic else 0, critic_over_count=critic.over_redaction_count if critic else 0, attack_attempts=len(attacks), attack_successes=attack_successes, successful_attack_families=[result.attack_family for result in attacks if result.status.value == "ATTACK_SUCCESS"])
    return {**history_update, **_with_privacy(state, closure_status=closure.status, current_stage="evaluate_closure"), **_record_stage(state, "evaluate_closure", started), "closure_result": closure}


def corrective_policy_decision(state: GraphState) -> dict:
    started = perf_counter()
    # Attack evidence becomes new candidate evidence; over-redaction critique alone does not create actions.
    corrective_findings = []
    for attack in state.get("attack_results", []):
        for finding in attack.findings:
            signal = finding.recovered_signal
            from privacyproof.detection.patterns import PatternDetector
            corrective_findings.extend(PatternDetector().detect_text(signal, confidence=min(1.0, finding.severity / 5.0)))
    if corrective_findings:
        fused = fuse_findings(corrective_findings)
        decisions = []
        for evidence in fused.groups:
            base_decision = decide_fused(evidence, estimate_probability(evidence), BENCHMARK_V1_POLICY).decision
            for finding in evidence.findings:
                finding_id = finding.id or finding.finding_id
                decisions.append(base_decision.model_copy(update={"finding_id": finding_id, "id": f"{base_decision.id}:{finding_id}"}))
        return {"fused_evidence": fused.groups, **_with_privacy(state, raw_findings=corrective_findings, decision_records=decisions, redaction_plan=[], current_stage="corrective_policy_decision", loop_count=state["privacy"].loop_count + 1), **_record_stage(state, "corrective_policy_decision", started)}
    return {"no_progress": True, **add_error(state, "corrective_policy_decision", "no_progress", "no executable corrective action was available"), **_with_privacy(state, current_stage="corrective_policy_decision"), **_record_stage(state, "corrective_policy_decision", started)}


def corrective_redaction(state: GraphState) -> dict:
    return sanitize_artifact_node(state)


def reverify_privacy(state: GraphState) -> dict:
    return blind_privacy_verification(state)
