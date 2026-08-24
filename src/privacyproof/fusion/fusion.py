from __future__ import annotations

from dataclasses import dataclass
from time import perf_counter

from privacyproof.domain.models import FusedPIIEvidence, PIIFinding
from .grouping import fuse_groups


@dataclass(frozen=True)
class FusionResult:
    groups: list[FusedPIIEvidence]
    latency_ms: float


def fuse_findings(findings: list[PIIFinding]) -> FusionResult:
    started = perf_counter()
    groups = fuse_groups(findings)
    return FusionResult(groups=groups, latency_ms=(perf_counter() - started) * 1000)
