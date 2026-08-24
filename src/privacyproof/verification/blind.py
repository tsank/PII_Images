from __future__ import annotations

from time import perf_counter

from privacyproof.detection.base import DetectionInput
from privacyproof.detection.face import FaceDetector
from privacyproof.detection.filename import FilenameDetector
from privacyproof.detection.metadata import MetadataDetector
from privacyproof.detection.ocr import OCRAdapter
from privacyproof.detection.patterns import PatternDetector
from privacyproof.detection.qr import QRDetector
from privacyproof.domain.models import BlindVerificationFinding
from privacyproof.fusion.normalization import normalize_finding
from .models import BlindVerificationInput, BlindVerificationResult, VerificationStatus


class BlindPrivacyVerifier:
    verifier_name = "blind_deterministic_v1"
    verifier_family = "independent_deterministic_verification"

    def __init__(self, ocr_adapter: OCRAdapter | None = None):
        self.ocr_adapter = ocr_adapter or OCRAdapter()

    def verify(self, input_data: BlindVerificationInput) -> BlindVerificationResult:
        started = perf_counter()
        path = input_data.artifact_path
        if not path.is_file():
            return BlindVerificationResult(status=VerificationStatus.VERIFICATION_ERROR, error="sanitized artifact is unavailable")
        findings: list[BlindVerificationFinding] = []
        latency: dict[str, float] = {}
        try:
            tick = perf_counter()
            observations = self.ocr_adapter.observe(path)
            latency["blind_ocr"] = (perf_counter() - tick) * 1000
            tick = perf_counter()
            raw = PatternDetector().detect(DetectionInput(path, ocr_observations=observations))
            latency["blind_patterns"] = (perf_counter() - tick) * 1000
            for finding in self._deduplicate(raw):
                if finding.confidence < 0.25:
                    continue
                findings.append(self._finding(finding, "ocr-pattern", input_data.artifact_version.version_id))
            for name, verifier in (("blind_qr", QRDetector()), ("blind_metadata", MetadataDetector()), ("blind_filename", FilenameDetector()), ("blind_face", FaceDetector())):
                tick = perf_counter()
                raw_findings = verifier.detect(DetectionInput(path, metadata=input_data.sanitized_metadata, ocr_observations=observations))
                latency[name] = (perf_counter() - tick) * 1000
                for item in self._deduplicate(raw_findings):
                    if name == "blind_qr" and not self._qr_contains_sensitive_data(item.text_excerpt):
                        continue
                    findings.append(self._finding(item, name, input_data.artifact_version.version_id))
        except Exception as exc:
            latency["total"] = (perf_counter() - started) * 1000
            return BlindVerificationResult(status=VerificationStatus.VERIFICATION_ERROR, latency_by_verifier_ms=latency, error=f"{type(exc).__name__}: {exc}")
        latency["total"] = (perf_counter() - started) * 1000
        return BlindVerificationResult(status=VerificationStatus.RESIDUAL_FOUND if findings else VerificationStatus.VERIFIED_CLEAN, findings=findings, latency_by_verifier_ms=latency)

    @staticmethod
    def _deduplicate(findings):
        selected = []
        for finding in sorted(findings, key=lambda item: item.confidence, reverse=True):
            normalized = normalize_finding(finding).normalized_value
            if any(finding.category == existing.category and normalized and normalized == normalize_finding(existing).normalized_value and (not finding.bbox or not existing.bbox or _overlaps(finding.bbox, existing.bbox)) for existing in selected):
                continue
            selected.append(finding)
        return selected

    def _finding(self, finding, evidence_ref: str, artifact_version: str) -> BlindVerificationFinding:
        return BlindVerificationFinding(id=f"blind:{finding.id or finding.finding_id}", verifier_name=self.verifier_name, verifier_family=self.verifier_family, residual_risk=finding.confidence, confidence=finding.confidence, finding_type=finding.category.value, evidence_ref=evidence_ref, pass_fail=False, independent_of_redactor=True, notable_notes="fresh inspection of sanitized artifact", artifact_version=artifact_version, bbox=finding.bbox, normalized_value=normalize_finding(finding).normalized_value)

    @staticmethod
    def _qr_contains_sensitive_data(payload: str | None) -> bool:
        if not payload:
            return False
        from privacyproof.detection.patterns import PatternDetector
        detector = PatternDetector()
        return bool(detector.detect_text(payload))


def _overlaps(left, right) -> bool:
    return max(0, min(left[2], right[2]) - max(left[0], right[0])) * max(0, min(left[3], right[3]) - max(left[1], right[1])) > 0
