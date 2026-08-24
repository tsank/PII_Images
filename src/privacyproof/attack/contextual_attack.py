from __future__ import annotations

import re

from privacyproof.domain.models import AttackFinding
from privacyproof.domain.enums import PIIType
from .base import AttackInput


class ContextualPrivacyAttack:
    attack_family = "contextual_linkage"
    attack_name = "role_department_city_linkage"

    def attack(self, input_data: AttackInput) -> list[AttackFinding]:
        text = " ".join(str(value) for value in input_data.metadata.values())
        roles = re.findall(r"\b(?:engineer|manager|analyst|director)\b", text, re.IGNORECASE)
        departments = re.findall(r"\b(?:engineering|finance|operations|platform)\b", text, re.IGNORECASE)
        cities = re.findall(r"\b(?:Austin|Boston|Denver|Seattle)\b", text, re.IGNORECASE)
        if roles and departments and cities:
            return [AttackFinding(id="attack:contextual:role-department-city", attack_name=self.attack_name, attack_family=self.attack_family, success=True, recovered_signal=f"{roles[0]}|{departments[0]}|{cities[0]}", severity=3.0, evidence_ref="metadata_context", suggested_remediation="evaluate contextual linkage through policy", category=PIIType.CONTEXTUAL_IDENTIFIER, confidence=0.6)]
        return []
