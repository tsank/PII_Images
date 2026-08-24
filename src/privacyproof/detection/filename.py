from __future__ import annotations

import re

from privacyproof.domain.enums import EvidenceType, FindingSource, PIIType
from privacyproof.domain.models import PIIFinding
from .base import DetectionInput, finding_id


class FilenameDetector:
    name = "filename_inspector"
    family = "filename"
    version = "1"
    EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
    PHONE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[ .-]?)?\d{3}[ .-]?(?:\d{3}[ .-]\d{4}|\d{4})(?!\d)")
    EMPLOYEE_ID = re.compile(r"(?<![A-Za-z0-9])(?:EMP|STAFF|WORKER|USER)[-_](?:TEST[-_])?\d{2,4}(?:[-_]\d{2,4})?(?![A-Za-z0-9])", re.IGNORECASE)

    def detect(self, input_data: DetectionInput) -> list[PIIFinding]:
        filename = input_data.image_path.name
        findings: list[PIIFinding] = []
        for category, pattern in ((PIIType.EMAIL, self.EMAIL), (PIIType.PHONE, self.PHONE), (PIIType.EMPLOYEE_ID, self.EMPLOYEE_ID)):
            for match in pattern.finditer(filename):
                value = match.group(0)
                findings.append(PIIFinding(
                    id=finding_id(self.name, f"{category.value}:{value}"),
                    category=category,
                    subtype="filename_token",
                    confidence=1.0,
                    source=FindingSource.METADATA,
                    detector_name=self.name,
                    evidence_type=EvidenceType.METADATA,
                    text_excerpt=value,
                    raw_evidence_ref="filename",
                    hard_zero_flag=True,
                ))
        return findings
