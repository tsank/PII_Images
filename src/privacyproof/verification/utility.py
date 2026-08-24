from __future__ import annotations

from pathlib import Path

from privacyproof.detection.base import DetectionInput
from privacyproof.detection.ocr import OCRAdapter
from privacyproof.domain.enums import Optionality
from privacyproof.domain.models import UtilityFinding
from privacyproof.fusion.normalization import normalize_value
from .models import UtilityVerificationInput, UtilityVerificationResult


class UtilityVerifier:
    verifier_name = "utility_v1"

    def __init__(self, ocr_adapter: OCRAdapter | None = None):
        self.ocr_adapter = ocr_adapter or OCRAdapter()

    def verify(self, input_data: UtilityVerificationInput) -> UtilityVerificationResult:
        observations = self.ocr_adapter.observe(Path(input_data.artifact_version.artifact_ref or ""))
        raw_text = " ".join(item.text for item in observations)
        text = normalize_value(raw_text)
        findings: list[UtilityFinding] = []
        lost: list[str] = []
        exact_fields: list[str] = []
        normalized_fields: list[str] = []
        retained_weight = 0.0
        total_weight = 0.0
        for field_name, expected in input_data.required_fields.items():
            weight = 1.0
            total_weight += weight
            exact_retained = expected.casefold() in raw_text.casefold()
            retained = exact_retained or normalize_value(expected) in text
            if exact_retained:
                exact_fields.append(field_name)
            elif retained:
                normalized_fields.append(field_name)
            if retained:
                retained_weight += weight
            else:
                lost.append(field_name)
            findings.append(UtilityFinding(id=f"utility:{field_name}", metric_name="required_field_recoverability", value=1.0 if retained else 0.0, threshold=1.0, pass_fail=retained, field_impacted=field_name, task_impact_score=weight, rationale="fresh OCR recoverability check on sanitized artifact"))
        for field_name, expected in input_data.optional_fields.items():
            retained = normalize_value(expected) in text
            findings.append(UtilityFinding(id=f"utility:{field_name}", metric_name="optional_field_recoverability", value=1.0 if retained else 0.0, threshold=0.0, pass_fail=retained, field_impacted=field_name, task_impact_score=0.0, rationale="optional field diagnostic"))
        return UtilityVerificationResult(findings=findings, task_utility_score=retained_weight / total_weight if total_weight else 1.0, required_fields_lost=lost, exact_recovered_fields=exact_fields, normalized_recovered_fields=normalized_fields)
