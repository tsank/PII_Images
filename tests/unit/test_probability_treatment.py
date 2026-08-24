from privacyproof.calibration.models import ProbabilityMode
from privacyproof.calibration.probability import estimate_probability
from privacyproof.domain.enums import FindingSource, PIIType
from privacyproof.domain.models import FusedPIIEvidence, PIIFinding


def test_provisional_probability_is_distinct_from_raw_confidence() -> None:
    finding = PIIFinding(id="email", category=PIIType.EMAIL, text_excerpt="a@example.com", confidence=0.7, source=FindingSource.REGEX, detector_name="patterns")
    evidence = FusedPIIEvidence(evidence_id="e1", findings=[finding], dependency_summary="regex derived from OCR")
    estimate = estimate_probability(evidence)

    assert estimate.mode == ProbabilityMode.PROVISIONAL
    assert 0.0 <= estimate.probability <= 1.0
    assert estimate.raw_confidences == [0.7]
    assert finding.confidence == 0.7


def test_heterogeneous_direct_evidence_is_at_least_as_strong() -> None:
    weak = FusedPIIEvidence(evidence_id="weak", findings=[PIIFinding(id="a", category=PIIType.EMAIL, text_excerpt="a@example.com", confidence=0.7, source=FindingSource.REGEX, detector_name="patterns")])
    strong = FusedPIIEvidence(evidence_id="strong", findings=[
        PIIFinding(id="a", category=PIIType.EMAIL, text_excerpt="a@example.com", confidence=0.7, source=FindingSource.REGEX, detector_name="patterns"),
        PIIFinding(id="b", category=PIIType.EMAIL, text_excerpt="a@example.com", confidence=0.8, source=FindingSource.METADATA, detector_name="metadata"),
    ])

    assert estimate_probability(strong).probability >= estimate_probability(weak).probability
