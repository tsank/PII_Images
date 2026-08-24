from privacyproof.evaluation import milestone45


class StubProvider:
    provider_name = "stub"
    model = "stub-model"


def test_true_flag_and_key_construct_provider(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("PRIVACYPROOF_RUN_LIVE_VLM", "yes")
    monkeypatch.setattr(milestone45, "OpenAIMultimodalProvider", lambda: StubProvider())

    discoverer = milestone45.build_live_discoverer()

    assert discoverer is not None
    assert discoverer.model == "stub-model"


def test_false_flag_does_not_construct_provider(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("PRIVACYPROOF_RUN_LIVE_VLM", "off")
    monkeypatch.setattr(milestone45, "OpenAIMultimodalProvider", lambda: (_ for _ in ()).throw(AssertionError("provider should not be constructed")))

    assert milestone45.build_live_discoverer() is None
