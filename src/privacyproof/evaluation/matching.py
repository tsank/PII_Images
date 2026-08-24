from __future__ import annotations

import re

from privacyproof.benchmark.models import GroundTruthPII, SourceChannel
from privacyproof.domain.enums import PIIType
from privacyproof.domain.models import PIIFinding


def normalize_value(value: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def iou(left: tuple[float, float, float, float] | None, right: tuple[int, int, int, int] | None) -> float:
    if left is None or right is None:
        return 0.0
    ax1, ay1, ax2, ay2 = left
    bx1, by1, bx2, by2 = right
    intersection = max(0.0, min(ax2, bx2) - max(ax1, bx1)) * max(0.0, min(ay2, by2) - max(ay1, by1))
    left_area = max(0.0, ax2 - ax1) * max(0.0, ay2 - ay1)
    right_area = max(0.0, bx2 - bx1) * max(0.0, by2 - by1)
    union = left_area + right_area - intersection
    return intersection / union if union else 0.0


def matches(finding: PIIFinding, truth: GroundTruthPII) -> bool:
    if finding.category != truth.category:
        return False
    if truth.source_channel in {SourceChannel.METADATA}:
        if truth.metadata_key and finding.metadata_key:
            return truth.metadata_key.lower() == finding.metadata_key.lower()
        return normalize_value(truth.value) == normalize_value(finding.text_excerpt)
    if truth.source_channel == SourceChannel.QR:
        return bool(truth.encoded_payload and truth.encoded_payload == finding.text_excerpt)
    if truth.source_channel == SourceChannel.FACE:
        return iou(finding.bbox, truth.bbox) >= 0.2
    if truth.source_channel == SourceChannel.FILENAME:
        return normalize_value(truth.value) in normalize_value(finding.text_excerpt)
    if truth.value and finding.text_excerpt:
        return normalize_value(truth.value) == normalize_value(finding.text_excerpt)
    if truth.bbox and finding.bbox:
        return iou(finding.bbox, truth.bbox) >= 0.2
    return False


def match_findings(findings: list[PIIFinding], ground_truth: list[GroundTruthPII]) -> tuple[list[tuple[PIIFinding, GroundTruthPII]], list[PIIFinding], list[GroundTruthPII]]:
    matched: list[tuple[PIIFinding, GroundTruthPII]] = []
    unmatched_findings = list(findings)
    unmatched_truth = list(ground_truth)
    for finding in findings:
        truth = next((candidate for candidate in unmatched_truth if matches(finding, candidate)), None)
        if truth is None:
            continue
        matched.append((finding, truth))
        unmatched_findings.remove(finding)
        unmatched_truth.remove(truth)
    return matched, unmatched_findings, unmatched_truth
