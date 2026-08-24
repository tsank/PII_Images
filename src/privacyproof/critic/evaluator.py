from __future__ import annotations

from time import perf_counter

from privacyproof.benchmark.models import GroundTruthUtilityField
from privacyproof.domain.models import BlindVerificationFinding, CoverageVerificationFinding, CriticFinding, RedactionAction, UtilityFinding
from .models import CriticResult
from .over_redaction import find_over_redaction
from .under_redaction import find_under_redaction


def evaluate_critic(blind_findings: list[BlindVerificationFinding], coverage_findings: list[CoverageVerificationFinding], utility_findings: list[UtilityFinding], actions: list[RedactionAction], utility_fields: list[GroundTruthUtilityField]) -> CriticResult:
    started = perf_counter()
    under = find_under_redaction(blind_findings, coverage_findings)
    over = find_over_redaction(actions, utility_findings, utility_fields)
    findings = under + over
    return CriticResult(findings=findings, under_redaction_count=len(under), over_redaction_count=len(over), latency_ms=(perf_counter() - started) * 1000)
