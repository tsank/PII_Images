from __future__ import annotations

from privacyproof.domain.enums import Optionality
from .models import GroundTruthUtilityField


def expense_claim_utility_fields(values: dict[str, str]) -> list[GroundTruthUtilityField]:
    defaults = {
        "vendor": (Optionality.REQUIRED, 0.30, "high"),
        "invoice_date": (Optionality.REQUIRED, 0.20, "high"),
        "total_amount": (Optionality.REQUIRED, 0.25, "high"),
        "tax_amount": (Optionality.REQUIRED, 0.10, "medium"),
        "expense_category": (Optionality.REQUIRED, 0.10, "medium"),
        "claim_reference": (Optionality.OPTIONAL, 0.03, "low"),
        "transaction_purpose": (Optionality.OPTIONAL, 0.02, "low"),
    }
    return [
        GroundTruthUtilityField(
            field_name=field_name,
            expected_value=values[field_name],
            required_or_optional=optionality,
            weight=weight,
            criticality=criticality,
            must_be_preserved=True,
            acceptable_transformation="whitespace-normalization",
        )
        for field_name, (optionality, weight, criticality) in defaults.items()
        if field_name in values
    ]
