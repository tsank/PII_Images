from __future__ import annotations

from pathlib import Path
from typing import Protocol

from privacyproof.domain.models import AttackFinding


class AttackInput:
    def __init__(self, artifact_path: Path, metadata: dict | None = None):
        self.artifact_path = Path(artifact_path)
        self.metadata = metadata or {}


class PrivacyAttack(Protocol):
    attack_family: str

    def attack(self, input_data: AttackInput) -> list[AttackFinding]:
        ...
