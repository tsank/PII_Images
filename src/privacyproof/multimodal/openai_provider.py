from __future__ import annotations

import base64
import json
import mimetypes
import os
from pathlib import Path

from .models import VLMDiscoveryResponse
from .prompts import PRIVACY_DISCOVERY_PROMPT


class OpenAIMultimodalProvider:
    provider_name = "openai"

    def __init__(self, api_key: str | None = None, model: str | None = None, timeout: float = 60.0):
        from dotenv import load_dotenv
        load_dotenv()
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        if not self.api_key:
            raise RuntimeError("OPENAI_API_KEY is not configured")
        self.model = model or os.getenv("PRIVACYPROOF_VLM_MODEL") or "gpt-4o-mini"
        self.detail = os.getenv("PRIVACYPROOF_VLM_DETAIL", "high")
        self.timeout = timeout

    def discover_structured(self, image_path: Path, prompt: str = PRIVACY_DISCOVERY_PROMPT) -> VLMDiscoveryResponse:
        try:
            from openai import OpenAI
        except ImportError as exc:
            raise RuntimeError("openai is required for the OpenAI multimodal provider") from exc
        media_type = mimetypes.guess_type(image_path.name)[0] or "image/png"
        encoded = base64.b64encode(image_path.read_bytes()).decode("ascii")
        client = OpenAI(api_key=self.api_key, timeout=self.timeout)
        try:
            response = client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": prompt},
                    {"role": "user", "content": [{"type": "text", "text": "Inspect this full image."}, {"type": "image_url", "image_url": {"url": f"data:{media_type};base64,{encoded}", "detail": self.detail}}]},
                ],
                response_format={"type": "json_object"},
            )
        except Exception as exc:
            raise RuntimeError(f"OpenAI multimodal discovery failed: {type(exc).__name__}") from exc
        content = response.choices[0].message.content if response.choices else None
        if not content:
            raise RuntimeError("OpenAI multimodal discovery returned no structured content")
        try:
            payload = json.loads(content)
            parsed = VLMDiscoveryResponse.model_validate(payload)
        except Exception as exc:
            raise RuntimeError("OpenAI multimodal response was not valid discovery JSON") from exc
        usage = response.usage.model_dump() if response.usage is not None else {}
        parsed.usage = usage
        parsed.model = self.model
        return parsed
