from privacyproof.benchmark.models import GroundTruthPII, SourceChannel
from privacyproof.domain.enums import PIIType
from privacyproof.domain.models import PIIFinding
from privacyproof.evaluation.matching import match_findings


def test_matching_uses_category_and_normalized_value() -> None:
    truth = GroundTruthPII(ground_truth_id="phone", category=PIIType.PHONE, value="555-0101", source_channel=SourceChannel.PRINTED_TEXT)
    finding = PIIFinding(id="f1", category=PIIType.PHONE, text_excerpt="555 0101", confidence=0.9)

    matched, false_positives, false_negatives = match_findings([finding], [truth])

    assert len(matched) == 1
    assert false_positives == []
    assert false_negatives == []


def test_matching_uses_metadata_key_for_metadata_findings() -> None:
    truth = GroundTruthPII(ground_truth_id="gps", category=PIIType.EXIF_GPS, value="1,2", metadata_key="GPSCoordinates", source_channel=SourceChannel.METADATA)
    finding = PIIFinding(id="gps", category=PIIType.EXIF_GPS, metadata_key="gpscoordinates", text_excerpt="different", confidence=1.0)

    assert match_findings([finding], [truth])[0]
