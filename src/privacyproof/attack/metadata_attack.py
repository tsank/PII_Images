from __future__ import annotations

from privacyproof.domain.models import AttackFinding
from privacyproof.domain.enums import PIIType
from .base import AttackInput


class MetadataPrivacyAttack:
    attack_family = "metadata_recovery"
    attack_name = "metadata_key_sweep"

    def attack(self, input_data: AttackInput) -> list[AttackFinding]:
        findings: list[AttackFinding] = []
        sensitive_tokens = ("gps", "author", "creator", "comment", "user", "device", "location")
        for key, value in input_data.metadata.items():
            if any(token in key.casefold() for token in sensitive_tokens) and value not in (None, "", {}):
                findings.append(AttackFinding(id=f"attack:metadata:{key}", attack_name=self.attack_name, attack_family=self.attack_family, success=True, recovered_signal=f"{key}={value}", severity=4.0, evidence_ref=f"metadata:{key}", suggested_remediation="strip sensitive metadata", category=PIIType.DOCUMENT_METADATA, confidence=1.0))
        return findings
