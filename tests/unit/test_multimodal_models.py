import pytest
from pydantic import ValidationError

from privacyproof.domain.enums import PIIType
from privacyproof.multimodal.discovery import parse_response
from privacyproof.multimodal.models import VLMDiscoveryResponse


def test_structured_response_parses_and_rejects_unknown_category() -> None:
    response = parse_response({"findings": [{"category": "NAME", "visible_value": "Synthetic Person", "confidence": 0.8}]})
    assert response.findings[0].category == PIIType.NAME
    assert response.findings[0].confidence == 0.8
    with pytest.raises(ValueError, match="malformed"):
        parse_response({"findings": [{"category": "UNKNOWN", "confidence": 0.8}]})


def test_malformed_json_is_not_empty_result() -> None:
    with pytest.raises(ValueError, match="malformed"):
        parse_response("not json")
