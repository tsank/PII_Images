from __future__ import annotations

from dataclasses import dataclass
from time import perf_counter

from privacyproof.domain.enums import PIIType
from privacyproof.domain.models import FusedPIIEvidence
from .models import CalibrationSample, ProbabilityEstimate, ProbabilityMode


@dataclass
class EmpiricalCalibrator:
    """Optional hook for labeled development data; not used by default."""

    samples: list[CalibrationSample]

    def predict(self, score: float) -> float:
        if not self.samples:
            return score
        ordered = sorted(self.samples, key=lambda sample: sample.score)
        lower = max((sample for sample in ordered if sample.score <= score), default=ordered[0])
        upper = min((sample for sample in ordered if sample.score >= score), default=ordered[-1])
        if lower.score == upper.score:
            return float(lower.label)
        fraction = (score - lower.score) / (upper.score - lower.score)
        return max(0.0, min(1.0, float(lower.label) + fraction * (float(upper.label) - float(lower.label))))


def _family(finding_detector: str, source: str) -> str:
    if source == "REGEX":
        return "ocr_derived_patterns"
    return finding_detector.split("_")[0]


def estimate_probability(evidence: FusedPIIEvidence, calibrator: EmpiricalCalibrator | None = None) -> ProbabilityEstimate:
    started = perf_counter()
    findings = evidence.findings
    if not findings:
        return ProbabilityEstimate(probability=0.0, method="empty_evidence", dependency_summary=evidence.dependency_summary)
    scores = [finding.confidence for finding in findings]
    families = sorted({_family(finding.detector_name, finding.source.value) for finding in findings})
    direct_scores = [finding.confidence for finding in findings if finding.source.value != "REGEX"]
    base = max(direct_scores or scores)
    independent_bonus = min(0.2, 0.1 * max(0, len(set(families)) - 1))
    estimate = min(0.99, base + independent_bonus)
    if all(finding.source.value == "REGEX" for finding in findings):
        estimate = min(0.85, base)
    mode = ProbabilityMode.PROVISIONAL
    method = "provisional_heterogeneous_evidence_mapping"
    if calibrator is not None:
        estimate = calibrator.predict(estimate)
        mode = ProbabilityMode.EMPIRICAL
        method = "optional_empirical_interpolation_hook"
    return ProbabilityEstimate(
        probability=max(0.0, min(1.0, estimate)),
        mode=mode,
        method=method,
        raw_confidences=scores,
        independent_families=families,
        dependency_summary=evidence.dependency_summary,
    )


def estimate_group_probabilities(groups: list[FusedPIIEvidence], calibrator: EmpiricalCalibrator | None = None) -> tuple[list[tuple[FusedPIIEvidence, ProbabilityEstimate]], float]:
    started = perf_counter()
    estimates = [(group, estimate_probability(group, calibrator)) for group in groups]
    return estimates, (perf_counter() - started) * 1000
