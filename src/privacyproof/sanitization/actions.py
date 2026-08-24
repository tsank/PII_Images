from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from privacyproof.domain.enums import FindingSource, PIIType
from privacyproof.benchmark.models import SourceChannel
from privacyproof.domain.models import RedactionAction, RedactionDecision


_TEXT_CATEGORIES = {
    PIIType.NAME, PIIType.PHONE, PIIType.EMAIL, PIIType.EMPLOYEE_ID,
    PIIType.GOVERNMENT_ID, PIIType.FINANCIAL_IDENTIFIER, PIIType.LICENSE_PLATE,
    PIIType.HIDDEN_TEXT, PIIType.DOCUMENT_METADATA,
}


def action_type_for_category(category: PIIType) -> str:
    if category == PIIType.FACE:
        return "mask_face"
    if category == PIIType.SIGNATURE:
        return "mask_signature"
    if category in {PIIType.QR_CODE, PIIType.BARCODE}:
        return "neutralize_code"
    if category in _TEXT_CATEGORIES:
        return "mask_region"
    if category in {PIIType.EXIF_GPS}:
        return "strip_metadata"
    if category in {PIIType.BADGE}:
        return "mask_region"
    return "mask_region"


def action_for_finding(finding, decision: RedactionDecision) -> RedactionAction:
    if getattr(finding, "source_channel", None) == SourceChannel.FILENAME or finding.raw_evidence_ref == "filename":
        selected_action = "sanitize_filename"
    elif getattr(finding, "source_channel", None) == SourceChannel.METADATA or finding.source == FindingSource.METADATA or (finding.category in {PIIType.EXIF_GPS, PIIType.DOCUMENT_METADATA, PIIType.HIDDEN_TEXT} and finding.bbox is None):
        selected_action = "strip_metadata"
    else:
        selected_action = action_type_for_category(finding.category)
    padding = 8 if selected_action == "neutralize_code" else 6 if selected_action in {"mask_face", "mask_signature"} else 3 if selected_action == "mask_region" else 0
    return RedactionAction(
        id=f"action_{decision.id or finding.id or finding.finding_id}",
        action_type=selected_action,
        bbox=finding.bbox,
        region_id=finding.id or finding.finding_id,
        replacement_type="opaque",
        reason=f"PROTECT decision for {finding.category.value}",
        estimated_privacy_reduction=1.0,
        padding=padding,
    )
