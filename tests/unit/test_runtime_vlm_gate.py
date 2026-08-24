from privacyproof.config.runtime import is_truthy, live_vlm_requested, should_run_live_vlm


def test_truthy_live_flag_values() -> None:
    assert all(is_truthy(value) for value in ("1", "true", "TRUE", "yes", "on"))
    assert not any(is_truthy(value) for value in (None, "", "0", "false", "off"))


def test_live_gate_requires_key_and_flag(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("PRIVACYPROOF_RUN_LIVE_VLM", "true")
    assert live_vlm_requested()
    assert should_run_live_vlm()
    monkeypatch.setenv("PRIVACYPROOF_RUN_LIVE_VLM", "false")
    assert not should_run_live_vlm()
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("PRIVACYPROOF_RUN_LIVE_VLM", "true")
    assert not should_run_live_vlm()
