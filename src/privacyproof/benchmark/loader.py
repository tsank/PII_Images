from __future__ import annotations

import json
from pathlib import Path

from .models import BenchmarkCase, BenchmarkSet, BenchmarkTier
from .validation import validate_cases


class BenchmarkLoader:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.manifests_dir = self.root / "controlled" / "manifests"
        self.challenge_manifests_dir = self.root / "challenge" / "manifests"
        self.tier1_manifests_dir = self.root / "tier1_clean" / "controlled" / "manifests"
        self.tier2_manifests_dir = self.root / "tier2_controlled_adversarial" / "manifests"
        self.tier3_manifests_dir = self.root / "tier3_challenge" / "manifests"

    def load_all(self) -> list[BenchmarkCase]:
        paths = self._manifest_paths()
        return [self._load_path(path) for path in paths]

    def load_by_tier(self, tier: BenchmarkTier) -> list[BenchmarkCase]:
        return [case for case in self.load_all() if case.tier == tier]

    def load_by_set(self, benchmark_set: BenchmarkSet) -> list[BenchmarkCase]:
        return [case for case in self.load_all() if case.benchmark_set == benchmark_set]

    def load_by_id(self, case_id: str) -> BenchmarkCase:
        for case in self.load_all():
            if case.case_id == case_id:
                return case
        raise KeyError(f"unknown benchmark case: {case_id}")

    def filter_by_challenge_tag(self, tag: str) -> list[BenchmarkCase]:
        return [case for case in self.load_all() if tag in case.challenge_tags]

    def filter_by_pii_category(self, category: str) -> list[BenchmarkCase]:
        return [case for case in self.load_all() if any(finding.category.value == category or finding.category.name == category for finding in case.expected_pii)]

    def filter_by_task_profile(self, task_profile_id: str) -> list[BenchmarkCase]:
        return [case for case in self.load_all() if case.task_profile_id == task_profile_id]

    def _manifest_paths(self) -> list[Path]:
        paths: list[Path] = []
        for directory in (self.manifests_dir, self.challenge_manifests_dir, self.tier1_manifests_dir, self.tier2_manifests_dir, self.tier3_manifests_dir):
            paths.extend(directory.glob("*.json"))
        return sorted(set(paths))

    def validate(self):
        return validate_cases(self.load_all(), self.root)

    @staticmethod
    def _load_path(path: Path) -> BenchmarkCase:
        return BenchmarkCase.model_validate_json(path.read_text(encoding="utf-8"))


def load_benchmark(root: Path) -> list[BenchmarkCase]:
    return BenchmarkLoader(root).load_all()
