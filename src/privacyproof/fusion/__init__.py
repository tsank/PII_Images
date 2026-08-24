"""Evidence normalization, dependency-aware grouping, and fusion."""

from .fusion import FusionResult, fuse_findings
from .grouping import fuse_groups, group_findings
from .normalization import NormalizedFinding, normalize_finding, normalize_findings, normalize_identifier, normalize_phone, normalize_value

__all__ = [
    "FusionResult",
    "NormalizedFinding",
    "fuse_findings",
    "fuse_groups",
    "group_findings",
    "normalize_finding",
    "normalize_findings",
    "normalize_identifier",
    "normalize_phone",
    "normalize_value",
]
