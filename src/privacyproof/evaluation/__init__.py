"""Deterministic detection evaluation and baseline reporting."""

from .matching import match_findings, matches
from .metrics import evaluate_case, summarize_evaluations

__all__ = [
    "evaluate_case",
    "match_findings",
    "matches",
    "run_baseline",
    "summarize_evaluations",
]
