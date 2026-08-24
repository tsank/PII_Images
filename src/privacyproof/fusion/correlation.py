from __future__ import annotations

from collections.abc import Iterable

from .normalization import NormalizedFinding


def dependency_summary(findings: Iterable[NormalizedFinding]) -> str:
    kinds = {finding.dependency_kind for finding in findings}
    if "derived_from_ocr" in kinds and len(kinds) == 1:
        return "regex evidence is treated as OCR-derived and not independent"
    if "derived_from_ocr" in kinds:
        return "OCR-derived regex evidence is down-weighted; direct evidence remains independent"
    return "evidence sources treated as independent at this provisional stage"


def correlation_summary(findings: Iterable[NormalizedFinding]) -> str:
    families = sorted({finding.finding.detector_name for finding in findings})
    return "contributing detectors: " + ", ".join(families)
