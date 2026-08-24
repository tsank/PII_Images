from __future__ import annotations

from privacyproof.detection.filename import FilenameDetector
from privacyproof.domain.models import AttackFinding
from .base import AttackInput


class FilenamePrivacyAttack:
    attack_family = "filename_recovery"
    attack_name = "filename_path_sweep"

    def attack(self, input_data: AttackInput) -> list[AttackFinding]:
        findings: list[AttackFinding] = []
        detector = FilenameDetector()
        for finding in detector.detect(__import__("privacyproof.detection.base", fromlist=["DetectionInput"]).DetectionInput(input_data.artifact_path)):
            findings.append(AttackFinding(id=f"attack:filename:{finding.id}", attack_name=self.attack_name, attack_family=self.attack_family, success=True, recovered_signal=finding.text_excerpt or "", severity=5.0, evidence_ref="filename", suggested_remediation="use a non-identifying output filename", category=finding.category, confidence=finding.confidence))
        return findings
