from __future__ import annotations

import cv2
from privacyproof.domain.enums import PIIType
from privacyproof.detection.patterns import PatternDetector
from privacyproof.domain.models import AttackFinding
from .base import AttackInput


class QRPrivacyAttack:
    attack_family = "qr_recovery"
    attack_name = "qr_variant_decode"

    def attack(self, input_data: AttackInput) -> list[AttackFinding]:
        image = cv2.imread(str(input_data.artifact_path))
        if image is None:
            return []
        variants = {"direct": image, "gray": cv2.cvtColor(image, cv2.COLOR_BGR2GRAY), "threshold": cv2.threshold(cv2.cvtColor(image, cv2.COLOR_BGR2GRAY), 160, 255, cv2.THRESH_BINARY)[1]}
        findings: list[AttackFinding] = []
        detector = cv2.QRCodeDetector()
        for variant, candidate in variants.items():
            payload, _, _ = detector.detectAndDecode(candidate)
            if payload and PatternDetector().detect_text(payload):
                findings.append(AttackFinding(id=f"attack:qr:{variant}", attack_name=self.attack_name, attack_family=self.attack_family, success=True, recovered_signal=payload, severity=5.0, evidence_ref=f"qr_variant:{variant}", suggested_remediation="neutralize complete code region", category=PIIType.QR_CODE, confidence=1.0, attack_variant=variant))
        return findings
