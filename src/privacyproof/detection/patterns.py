from __future__ import annotations

import re

from privacyproof.domain.enums import EvidenceType, FindingSource, PIIType
from privacyproof.domain.models import PIIFinding
from .base import DetectionInput, OCRObservation, finding_id


class PatternDetector:
    name = "deterministic_patterns"
    family = "patterns"
    version = "1"

    EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
    PHONE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[ .-]?)?(?:\(?\d{3}\)?[ .-]?)(?:\d{3}[ .-]\d{4}|\d{4})(?!\d)")
    EMPLOYEE_ID = re.compile(r"\b(?:EMP|STAFF|WORKER|USER)[-_](?:TEST[-_])?\d{2,4}(?:[-_]\d{2,4})?\b", re.IGNORECASE)
    FINANCIAL = re.compile(r"(?<!\d)(?:\d[ -]?){12,19}(?!\d)")
    GOVERNMENT = re.compile(r"\b(?:GOV|SSN|TAX)[- ]?(?:TEST[- ])?\d{3,4}(?:[- ]\d{2,4}){1,2}\b", re.IGNORECASE)
    BADGE = re.compile(r"\bBADGE(?:[- ]ID)?[- ]?[A-Z0-9-]{4,}\b", re.IGNORECASE)

    def detect(self, input_data: DetectionInput) -> list[PIIFinding]:
        findings: list[PIIFinding] = []
        observations = self._deduplicate_observations(list(input_data.ocr_observations))
        for line in self._lines(observations):
            findings.extend(self._detect_line(line))
        return findings

    @staticmethod
    def _deduplicate_observations(observations: list[OCRObservation]) -> list[OCRObservation]:
        selected: list[OCRObservation] = []
        for observation in sorted(observations, key=lambda item: item.confidence, reverse=True):
            if observation.bbox is None:
                selected.append(observation)
                continue
            x1, y1, width, height = observation.bbox
            x2, y2 = x1 + width, y1 + height
            overlaps = False
            for existing in selected:
                if existing.bbox is None:
                    continue
                ex1, ey1, ewidth, eheight = existing.bbox
                ex2, ey2 = ex1 + ewidth, ey1 + eheight
                intersection = max(0, min(x2, ex2) - max(x1, ex1)) * max(0, min(y2, ey2) - max(y1, ey1))
                union = width * height + ewidth * eheight - intersection
                if union and intersection / union >= 0.6:
                    overlaps = True
                    break
            if not overlaps:
                selected.append(observation)
        return selected

    @staticmethod
    def _lines(observations: list[OCRObservation]) -> list[list[OCRObservation]]:
        lines: list[list[OCRObservation]] = []
        for observation in sorted(observations, key=lambda item: (item.bbox[1] if item.bbox else 0, item.bbox[0] if item.bbox else 0)):
            if observation.bbox is None:
                lines.append([observation])
                continue
            top = observation.bbox[1]
            height = observation.bbox[3]
            line = next((candidate for candidate in lines if candidate[0].bbox and abs(candidate[0].bbox[1] - top) <= max(height, candidate[0].bbox[3])), None)
            if line is None:
                lines.append([observation])
            else:
                line.append(observation)
        return [sorted(line, key=lambda item: item.bbox[0] if item.bbox else 0) for line in lines]

    def _detect_line(self, observations: list[OCRObservation]) -> list[PIIFinding]:
        if len(observations) == 1:
            return self.detect_observation(observations[0])
        text = ""
        offsets: list[tuple[int, int, OCRObservation]] = []
        cursor = 0
        for index, observation in enumerate(observations):
            if index and not observation.text.startswith("@") and not observations[index - 1].text.endswith("@"):
                text += " "
                cursor += 1
            start = cursor
            text += observation.text
            cursor += len(observation.text)
            offsets.append((start, cursor, observation))
        findings: list[PIIFinding] = []
        for category, rule in ((PIIType.EMAIL, self.EMAIL), (PIIType.PHONE, self.PHONE), (PIIType.EMPLOYEE_ID, self.EMPLOYEE_ID), (PIIType.GOVERNMENT_ID, self.GOVERNMENT), (PIIType.FINANCIAL_IDENTIFIER, self.FINANCIAL), (PIIType.BADGE, self.BADGE)):
            for match in rule.finditer(text):
                matched_tokens = [item for start, end, item in offsets if start < match.end() and end > match.start()]
                bboxes = [item.bbox for item in matched_tokens if item.bbox]
                bbox = None
                if bboxes:
                    bbox = (min(box[0] for box in bboxes), min(box[1] for box in bboxes), max(box[0] + box[2] for box in bboxes), max(box[1] + box[3] for box in bboxes))
                findings.append(self._finding(category, match.group(0), matched_tokens[0].confidence if matched_tokens else 0.0, bbox, match.start()))
        return findings

    def _finding(self, category: PIIType, value: str, confidence: float, bbox: tuple[int, int, int, int] | None, offset: int) -> PIIFinding:
        geometry = ":".join(str(int(value)) for value in bbox) if bbox else "unlocalized"
        return PIIFinding(id=finding_id(self.name, f"{category.value}:{offset}:{geometry}:{value}"), category=category, subtype="regex", confidence=confidence, source=FindingSource.REGEX, detector_name=self.name, evidence_type=EvidenceType.REGEX, bbox=bbox, text_excerpt=value, hard_zero_flag=category in {PIIType.EMAIL, PIIType.PHONE, PIIType.EMPLOYEE_ID, PIIType.GOVERNMENT_ID, PIIType.FINANCIAL_IDENTIFIER})

    def detect_text(self, text: str, confidence: float = 1.0, bbox: tuple[int, int, int, int] | None = None) -> list[PIIFinding]:
        return self.detect_observation(OCRObservation(text=text, confidence=confidence, bbox=bbox, engine="text_input"))

    def detect_observation(self, observation: OCRObservation) -> list[PIIFinding]:
        rules = (
            (PIIType.EMAIL, self.EMAIL),
            (PIIType.PHONE, self.PHONE),
            (PIIType.EMPLOYEE_ID, self.EMPLOYEE_ID),
            (PIIType.GOVERNMENT_ID, self.GOVERNMENT),
            (PIIType.FINANCIAL_IDENTIFIER, self.FINANCIAL),
            (PIIType.BADGE, self.BADGE),
        )
        findings: list[PIIFinding] = []
        for category, rule in rules:
            for match in rule.finditer(observation.text):
                value = match.group(0)
                geometry = ":".join(str(int(value)) for value in observation.bbox) if observation.bbox else "unlocalized"
                findings.append(PIIFinding(
                    id=finding_id(self.name, f"{category.value}:{match.start()}:{geometry}:{value}"),
                    category=category,
                    subtype="regex",
                    confidence=observation.confidence,
                    source=FindingSource.REGEX,
                    detector_name=self.name,
                    evidence_type=EvidenceType.REGEX,
                    bbox=(observation.bbox[0], observation.bbox[1], observation.bbox[0] + observation.bbox[2], observation.bbox[1] + observation.bbox[3]) if observation.bbox else None,
                    text_excerpt=value,
                    hard_zero_flag=category in {PIIType.EMAIL, PIIType.PHONE, PIIType.EMPLOYEE_ID, PIIType.GOVERNMENT_ID, PIIType.FINANCIAL_IDENTIFIER},
                ))
        return findings
