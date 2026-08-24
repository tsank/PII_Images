from privacyproof.release.gate import assess_capability_envelope, evaluate_release_gate
from privacyproof.release.models import CapabilityEnvelope, ReleaseDecisionState


def _kwargs(**overrides):
    values = {
        "closure_status": "ACHIEVED",
        "coverage": 1.0,
        "decisions": [],
        "verification": {"status": "verified_clean", "hard_zero_residual_count": 0},
        "critic": {"under_redaction_count": 0, "over_redaction_count": 0},
        "attacks": {"successful": 0},
        "utility_score": 1.0,
        "assurance": [{"capability": name, "status": "AVAILABLE"} for name in ("structured_text", "face", "encoded_qr", "metadata")],
        "mandatory_capabilities": ["structured_text", "face", "encoded_qr", "metadata"],
        "capability_envelope": CapabilityEnvelope.SUPPORTED,
        "complex_image": False,
    }
    values.update(overrides)
    return values


def test_clean_closure_with_complete_assurance_is_approved() -> None:
    result = evaluate_release_gate(**_kwargs())

    assert result.decision == ReleaseDecisionState.APPROVED
    assert result.reason_codes == []


def test_incomplete_assurance_denies_even_when_closure_is_achieved() -> None:
    result = evaluate_release_gate(**_kwargs(assurance=[{"capability": "structured_text", "status": "AVAILABLE"}, {"capability": "face", "status": "PARTIAL"}, {"capability": "encoded_qr", "status": "AVAILABLE"}, {"capability": "metadata", "status": "AVAILABLE"}], capability_envelope=CapabilityEnvelope.PARTIALLY_SUPPORTED))

    assert result.decision == ReleaseDecisionState.DENIED
    assert "ASSURANCE_INCOMPLETE" in result.reason_codes


def test_complex_image_outside_envelope_is_denied() -> None:
    result = evaluate_release_gate(**_kwargs(capability_envelope=CapabilityEnvelope.OUTSIDE_VALIDATED_ENVELOPE, complex_image=True))

    assert result.decision == ReleaseDecisionState.DENIED
    assert "OUTSIDE_VALIDATED_CAPABILITY" in result.reason_codes


def test_supported_envelope_is_not_inferred_from_zero_attacks() -> None:
    envelope = assess_capability_envelope([], complex_image=True)

    assert envelope == CapabilityEnvelope.OUTSIDE_VALIDATED_ENVELOPE
