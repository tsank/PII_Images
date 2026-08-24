from __future__ import annotations

from time import perf_counter

from .base import AttackInput, PrivacyAttack
from .models import AttackResult, AttackStatus


class AttackSuite:
    def __init__(self, attacks: list[PrivacyAttack]):
        self.attacks = attacks

    def run(self, input_data: AttackInput) -> list[AttackResult]:
        results: list[AttackResult] = []
        for attack in self.attacks:
            started = perf_counter()
            try:
                findings = attack.attack(input_data)
                results.append(AttackResult(status=AttackStatus.SUCCESS if findings else AttackStatus.FAILURE, findings=findings, latency_ms=(perf_counter() - started) * 1000, attack_family=attack.attack_family, variant=getattr(attack, "attack_name", attack.attack_family)))
            except ImportError as exc:
                results.append(AttackResult(status=AttackStatus.UNAVAILABLE, error=str(exc), latency_ms=(perf_counter() - started) * 1000, attack_family=attack.attack_family, variant=getattr(attack, "attack_name", attack.attack_family)))
            except Exception as exc:
                results.append(AttackResult(status=AttackStatus.ERROR, error=f"{type(exc).__name__}: {exc}", latency_ms=(perf_counter() - started) * 1000, attack_family=attack.attack_family, variant=getattr(attack, "attack_name", attack.attack_family)))
        return results
