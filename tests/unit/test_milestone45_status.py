from pathlib import Path

from privacyproof.evaluation.milestone45 import run_milestone45


def test_not_requested_does_not_fake_score(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("PRIVACYPROOF_RUN_LIVE_VLM", "false")
    report = run_milestone45(Path("data/benchmark_v1"), tmp_path / "report.json")

    assert report.tier2.d1_vlm_only.status == "not_run"
    assert report.tier2.d1_vlm_only.metrics is None
    assert report.tier2.d1_vlm_only.api_request_count == 0
    assert report.tier2.d2_fused_cost_aware.status == "fallback_d0"


def test_requested_without_key_is_unavailable(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("PRIVACYPROOF_RUN_LIVE_VLM", "1")
    report = run_milestone45(Path("data/benchmark_v1"), tmp_path / "report.json")

    assert report.tier2.d1_vlm_only.status == "unavailable"
    assert report.tier2.d1_vlm_only.metrics is None
    assert report.tier2.d2_fused_cost_aware.fallback_to_d0
