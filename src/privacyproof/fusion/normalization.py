from __future__ import annotations

import re
from dataclasses import dataclass

from privacyproof.domain.models import PIIFinding


@dataclass(frozen=True)
class NormalizedFinding:
    finding: PIIFinding
    normalized_value: str
    normalized_metadata_key: str | None
    dependency_kind: str


def normalize_value(value: str | None) -> str:
    return re.sub(r"[^a-z0-9@.]", "", (value or "").casefold())


def normalize_phone(value: str | None) -> str:
    return re.sub(r"\D", "", value or "")


def normalize_identifier(value: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (value or "").casefold())


def normalize_finding(finding: PIIFinding) -> NormalizedFinding:
    raw_value = finding.text_excerpt
    if finding.category.value == "PHONE":
        normalized = normalize_phone(raw_value)
    elif finding.category.value in {"EMPLOYEE_ID", "GOVERNMENT_ID", "FINANCIAL_IDENTIFIER"}:
        normalized = normalize_identifier(raw_value)
    else:
        normalized = normalize_value(raw_value)
    dependency_kind = "derived_from_ocr" if finding.source.value == "REGEX" and finding.raw_evidence_ref in {None, ""} else "direct"
    return NormalizedFinding(
        finding=finding,
        normalized_value=normalized,
        normalized_metadata_key=(finding.metadata_key or "").casefold() or None,
        dependency_kind=dependency_kind,
    )


def normalize_findings(findings: list[PIIFinding]) -> list[NormalizedFinding]:
    return [normalize_finding(finding) for finding in findings]
