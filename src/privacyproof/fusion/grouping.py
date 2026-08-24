from __future__ import annotations

from dataclasses import dataclass

from privacyproof.domain.models import FusedPIIEvidence, PIIFinding
from .correlation import correlation_summary, dependency_summary
from .normalization import NormalizedFinding, normalize_findings


def _overlap(left: PIIFinding, right: PIIFinding) -> bool:
    if left.bbox is None or right.bbox is None:
        return False
    ax1, ay1, ax2, ay2 = left.bbox
    bx1, by1, bx2, by2 = right.bbox
    intersection = max(0.0, min(ax2, bx2) - max(ax1, bx1)) * max(0.0, min(ay2, by2) - max(ay1, by1))
    return intersection > 0


def _same_candidate(left: NormalizedFinding, right: NormalizedFinding) -> bool:
    if left.finding.category != right.finding.category:
        return False
    if left.normalized_metadata_key or right.normalized_metadata_key:
        return left.normalized_metadata_key == right.normalized_metadata_key
    if left.normalized_value and right.normalized_value and left.normalized_value == right.normalized_value:
        # Identical values from separate regions are separate occurrences.
        if left.finding.bbox is not None and right.finding.bbox is not None:
            return _overlap(left.finding, right.finding)
        return True
    return _overlap(left.finding, right.finding)


def group_findings(findings: list[PIIFinding]) -> list[list[NormalizedFinding]]:
    normalized = normalize_findings(findings)
    groups: list[list[NormalizedFinding]] = []
    for candidate in normalized:
        group = next((group for group in groups if any(_same_candidate(candidate, existing) for existing in group)), None)
        if group is None:
            groups.append([candidate])
        else:
            group.append(candidate)
    return groups


def _group_confidence(group: list[NormalizedFinding]) -> float:
    direct = [item.finding.confidence for item in group if item.dependency_kind == "direct"]
    derived = [item.finding.confidence for item in group if item.dependency_kind == "derived_from_ocr"]
    if direct:
        return min(1.0, max(direct) + min(0.15, 0.05 * max(0, len(direct) - 1)))
    return max(derived, default=0.0)


def _detector_family(finding: PIIFinding) -> str:
    if finding.source.value == "REGEX":
        return "patterns"
    if finding.source.value == "QR_BARCODE":
        return "qr"
    if finding.source.value == "METADATA":
        return "metadata"
    if finding.source.value == "FACE":
        return "face"
    if finding.source.value == "VLM":
        return "multimodal_vlm"
    return finding.detector_name


def fuse_groups(findings: list[PIIFinding]) -> list[FusedPIIEvidence]:
    fused: list[FusedPIIEvidence] = []
    for index, group in enumerate(group_findings(findings)):
        normalized_values = sorted({item.normalized_value for item in group if item.normalized_value})
        fused.append(FusedPIIEvidence(
            evidence_id=f"evidence-group-{index:04d}",
            group_id=f"group-{index:04d}",
            findings=[item.finding for item in group],
            deduplication_summary=f"grouped {len(group)} related finding(s)",
            evidence_confidence=_group_confidence(group),
            correlation_summary=correlation_summary(group),
            normalized_values=normalized_values,
            detector_families=sorted({_detector_family(item.finding) for item in group}),
            dependency_summary=dependency_summary(group),
        ))
    return fused
