from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class VLMConfig:
    model: str = "gpt-4o-mini"
    prompt_version: str = "privacy_discovery_v1"


def load_vlm_config() -> VLMConfig:
    from dotenv import load_dotenv
    load_dotenv()
    return VLMConfig(model=os.getenv("PRIVACYPROOF_VLM_MODEL") or "gpt-4o-mini")


def has_vlm_credentials() -> bool:
    from dotenv import load_dotenv
    load_dotenv()
    return bool(os.getenv("OPENAI_API_KEY"))


def is_truthy(value: str | None) -> bool:
    return (value or "").strip().casefold() in {"1", "true", "yes", "on"}


def live_vlm_requested() -> bool:
    from dotenv import load_dotenv
    load_dotenv()
    return is_truthy(os.getenv("PRIVACYPROOF_RUN_LIVE_VLM"))


def should_run_live_vlm() -> bool:
    return has_vlm_credentials() and live_vlm_requested()