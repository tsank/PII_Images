from __future__ import annotations

from typing import Any

from privacyproof.domain.enums import EvidenceType, FindingSource, PIIType
from privacyproof.domain.models import PIIFinding
from .base import DetectionInput, finding_id


class MetadataDetector:
    name = "metadata_inspector"
    family = "metadata"
    version = "1"

    _rules = {
        "gps": PIIType.EXIF_GPS,
        "gpscoordinates": PIIType.EXIF_GPS,
        "author": PIIType.DOCUMENT_METADATA,
        "creator": PIIType.DOCUMENT_METADATA,
        "comment": PIIType.HIDDEN_TEXT,
        "hidden_text": PIIType.HIDDEN_TEXT,
        "device": PIIType.DOCUMENT_METADATA,
        "userid": PIIType.DOCUMENT_METADATA,
        "user_id": PIIType.DOCUMENT_METADATA,
    }

    def detect(self, input_data: DetectionInput) -> list[PIIFinding]:
        findings: list[PIIFinding] = []
        for key, value in input_data.metadata.items():
            category = self._rules.get(key.lower())
            if category is None or value in (None, "", [], {}):
                continue
            findings.append(PIIFinding(
                id=finding_id(self.name, key),
                category=category,
                subtype="metadata_field",
                confidence=1.0,
                source=FindingSource.METADATA,
                detector_name=self.name,
                evidence_type=EvidenceType.METADATA,
                metadata_key=key,
                text_excerpt=str(value),
                raw_evidence_ref=f"metadata:{key}",
                hard_zero_flag=category in {PIIType.EXIF_GPS, PIIType.DOCUMENT_METADATA},
            ))
        return findings
