from __future__ import annotations

import json
import mimetypes
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO

from privacyproof.evaluation.milestone5 import _metadata_for_case
from privacyproof.graph.builder import build_privacy_graph
from privacyproof.config.benchmark_v1 import BENCHMARK_V1_POLICY
from privacyproof.release import PrivacyProofRecord, assess_capability_envelope, evaluate_release_gate
from privacyproof.sanitization.lineage import sha256_file
from PIL import Image
from .models import AnalyzeOptions, AnalyzeResponse


class PrivacyProofService:
    def __init__(self, root: Path | None = None):
        self.root = Path(root or Path.cwd())
        self.storage = self.root / "artifacts" / "demo" / "runs"
        self.storage.mkdir(parents=True, exist_ok=True)
        self.artifacts: dict[str, Path] = {}
        self.privacyproofs: dict[str, PrivacyProofRecord] = {}

    def save_upload(self, stream: BinaryIO, filename: str, content_type: str | None) -> tuple[str, Path]:
        allowed = {"image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp"}
        suffix = Path(filename).suffix.casefold()
        if content_type not in allowed or suffix not in allowed.values():
            raise ValueError("unsupported image format; use PNG, JPEG, or WebP")
        run_id = uuid.uuid4().hex
        path = self.storage / run_id / f"original{suffix}"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as output:
            shutil.copyfileobj(stream, output)
        if path.stat().st_size > 12 * 1024 * 1024:
            path.unlink(missing_ok=True)
            raise ValueError("image exceeds the 12 MB upload limit")
        artifact_id = f"original-{run_id}"
        self.artifacts[artifact_id] = path
        return run_id, path

    def analyze(self, run_id: str, image_path: Path, options: AnalyzeOptions) -> AnalyzeResponse:
        original_id = f"original-{run_id}"
        if options.mode == "base":
            return AnalyzeResponse(run_id=run_id, mode="base", status="completed", original_image_url=f"/api/artifacts/{original_id}", verification={"status": "not_run", "residual_count": None, "hard_zero_residual_count": None, "coverage": None, "utility_score": None}, critic={"under_redaction_count": None, "over_redaction_count": None, "findings": []}, attacks={"attempted": None, "successful": None, "findings": []}, closure={"status": "not_run", "iterations": []}, lineage=[{"version": "I0", "artifact_id": original_id, "stage": "ingest_image"}], latency={}, capability_envelope="NOT_EVALUATED", capability_assurance=[])
        try:
            result = build_privacy_graph(checkpointer=False).invoke({"image_path": str(image_path), "image_id": run_id, "metadata": {}, "oracle_mode": False}, config={"recursion_limit": 100})
            privacy = result["privacy"]
            sanitized = privacy.artifact_versions[-1] if len(privacy.artifact_versions) > 1 else None
            sanitized_id = None
            if sanitized and sanitized.artifact_ref:
                sanitized_id = f"sanitized-{run_id}"
                self.artifacts[sanitized_id] = Path(sanitized.artifact_ref)
            verification = result.get("verification_result")
            coverage = result.get("coverage_result")
            utility = result.get("utility_result")
            critic = result.get("critic_result")
            attacks = result.get("attack_results", [])
            closure = result.get("closure_result")
            closure_status = getattr(closure, "status", privacy.closure_status)
            closure_status = closure_status.value if hasattr(closure_status, "value") else str(closure_status)
            hard_zero_types = {"NAME", "PHONE", "EMAIL", "EMPLOYEE_ID", "FACE", "QR_CODE", "DOCUMENT_METADATA", "EXIF_GPS"}
            residuals = [{"category": item.finding_type, "verifier_source": item.evidence_ref, "bbox": item.bbox, "hard_zero": item.finding_type in hard_zero_types} for item in verification.findings] if verification else []
            assurance = [item.model_dump(mode="json") for item in result.get("capability_assessments", [])]
            complex_image = Image.open(image_path).width >= 1000
            envelope = assess_capability_envelope(assurance, complex_image=complex_image)
            gate = evaluate_release_gate(closure_status=closure_status, coverage=coverage.coverage_percentage if coverage else None, decisions=[item.model_dump(mode="json") for item in privacy.decision_records], verification={"status": getattr(verification, "status", "verification_error"), "hard_zero_residual_count": sum(item["hard_zero"] for item in residuals) if verification else None}, critic={"under_redaction_count": critic.under_redaction_count if critic else 0, "over_redaction_count": critic.over_redaction_count if critic else 0}, attacks={"successful": sum(item.status.value == "ATTACK_SUCCESS" for item in attacks)}, utility_score=utility.task_utility_score if utility else None, assurance=assurance, mandatory_capabilities=BENCHMARK_V1_POLICY.mandatory_capabilities, capability_envelope=envelope, complex_image=complex_image)
            sanitized_hash = sha256_file(Path(sanitized.artifact_ref)) if sanitized and sanitized.artifact_ref else None
            certificate = PrivacyProofRecord(certificate_id=f"privacyproof-{run_id}", run_id=run_id, issued_at=datetime.now(timezone.utc).isoformat(), certificate_status="ISSUED" if gate.decision.value == "APPROVED" else "NOT_ISSUED", policy_version=BENCHMARK_V1_POLICY.version, task_profile=options.task_profile, source_artifact_id=original_id, source_sha256=sha256_file(image_path), sanitized_artifact_id=sanitized_id, sanitized_sha256=sanitized_hash, closure_status=closure_status, release_decision=gate.decision, release_reason_codes=gate.reason_codes, capability_envelope=envelope, capability_assessment_summary=assurance, findings_summary={"count": len(privacy.raw_findings)}, decisions_summary={"count": len(privacy.decision_records)}, sanitization_summary={"actions_planned": len(privacy.redaction_plan)}, verification_summary={"status": getattr(verification, "status", "verification_error"), "residual_count": len(residuals)}, critic_summary={"under_redaction_count": critic.under_redaction_count if critic else 0}, attack_summary={"attempted": len(attacks), "successful": sum(item.status.value == "ATTACK_SUCCESS" for item in attacks)}, utility_summary={"score": utility.task_utility_score if utility else None}, artifact_lineage=[{"version_id": item.version_id, "hash": item.asset_hash or item.hash, "parent_version_id": item.parent_version_id} for item in privacy.artifact_versions], remediation_iterations=privacy.loop_count, limitations=["This evidence-backed record reflects only the configured capabilities executed for this run.", "It is not a universal guarantee that no sensitive information exists."])
            self.privacyproofs[run_id] = certificate
            (self.storage / run_id / f"privacyproof-{certificate.certificate_id}.json").write_text(certificate.model_dump_json(indent=2) + "\n", encoding="utf-8")
            release_fields = {"release_decision": gate.decision.value, "release_reason_codes": gate.reason_codes, "certificate_status": certificate.certificate_status, "privacyproof": certificate.model_dump(mode="json"), "sanitized_download_url": f"/api/release-artifacts/{run_id}" if certificate.certificate_status == "ISSUED" else None}
            return AnalyzeResponse(run_id=run_id, mode="protected", status="completed", original_image_url=f"/api/artifacts/{original_id}", sanitized_image_url=f"/api/artifacts/{sanitized_id}" if sanitized_id else None, findings=[finding.model_dump(mode="json") for finding in privacy.raw_findings], decisions=[decision.model_dump(mode="json") for decision in privacy.decision_records], verification={"status": getattr(verification, "status", "verification_error"), "residual_count": len(residuals) if verification else None, "hard_zero_residual_count": sum(item["hard_zero"] for item in residuals) if verification else None, "coverage": coverage.coverage_percentage if coverage else None, "known_finding_coverage": coverage.coverage_percentage if coverage else None, "utility_score": utility.task_utility_score if utility else None, "residuals": residuals}, critic={"under_redaction_count": critic.under_redaction_count if critic else 0, "over_redaction_count": critic.over_redaction_count if critic else 0, "findings": [finding.model_dump(mode="json") for finding in privacy.critic_findings]}, attacks={"attempted": len(attacks), "successful": sum(result.status.value == "ATTACK_SUCCESS" for result in attacks), "findings": [finding.model_dump(mode="json") for finding in privacy.attack_findings]}, closure={"status": closure_status, "iterations": privacy.closure_history}, lineage=[{"version": f"I{index}", "artifact_id": version.version_id, "stage": version.created_by_stage, "reason": version.reason, "hash": (version.asset_hash or version.hash or "")[:12]} for index, version in enumerate(privacy.artifact_versions)], latency=privacy.latency_by_stage, assurance=assurance, capability_envelope=envelope.value, capability_assurance=assurance, escalation_required=result.get("escalation_required", False), escalation_reasons=result.get("escalation_reasons", []), **release_fields, error=None)
        except Exception as exc:
            return AnalyzeResponse(run_id=run_id, mode="protected", status="failed", original_image_url=f"/api/artifacts/{original_id}", verification={"status": "verification_error"}, critic={"under_redaction_count": None, "over_redaction_count": None, "findings": []}, attacks={"attempted": None, "successful": None, "findings": []}, closure={"status": "BLOCKED", "iterations": []}, error=f"graph execution failed: {type(exc).__name__}")

    def get_artifact(self, artifact_id: str) -> Path | None:
        path = self.artifacts.get(artifact_id)
        return path if path and path.is_file() else None

    def get_privacyproof(self, run_id: str) -> PrivacyProofRecord | None:
        return self.privacyproofs.get(run_id)

    def get_releasable_artifact(self, run_id: str) -> Path | None:
        certificate = self.privacyproofs.get(run_id)
        if certificate is None or certificate.certificate_status != "ISSUED" or not certificate.sanitized_artifact_id:
            return None
        return self.get_artifact(certificate.sanitized_artifact_id)

    def fixtures(self) -> list[dict[str, str]]:
        candidates = [
            ("tier1-clean-control", self.root / "data/benchmark_v1/controlled/images/controlled_42_000.png"),
            ("tier2-controlled-adversarial", self.root / "data/benchmark_v1/tier2_controlled_adversarial/images/tier2_42_000.png"),
            ("tier3-office-scene", self.root / "data/benchmark_v1/tier3_challenge/images/tier3_office_expense_review_001.png"),
        ]
        fixtures: list[dict[str, str]] = []
        for fixture_id, path in candidates:
            if path.is_file():
                artifact_id = f"fixture-{fixture_id}"
                self.artifacts[artifact_id] = path
                fixtures.append({"id": artifact_id, "label": fixture_id})
        return fixtures
