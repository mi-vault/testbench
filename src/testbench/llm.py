from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from testbench.config import Settings
from testbench.insights import build_digest_prompt, deterministic_digest

# Step 15b: optional LLM digest over an OpenAI-compatible chat endpoint.
# stdlib-only (urllib) so the zero-dependency core stays intact; the
# transport is injectable for tests. The LLM only rewrites rule-based facts
# from Step 15a — it never becomes a source of truth, and any provider
# failure falls back to the deterministic digest.

Transport = Callable[[str, bytes, dict[str, str], float], dict[str, Any]]


class LlmDigestClient:
    """Minimal OpenAI-compatible chat-completions client."""

    def __init__(self, settings: Settings, transport: Transport | None = None) -> None:
        self._base_url = settings.llm_base_url.rstrip("/")
        self._api_key = settings.llm_api_key
        self._model = settings.llm_model
        self._transport = transport or self._urllib_transport

    @property
    def configured(self) -> bool:
        """True when a provider base URL, key, and model are all set."""
        return bool(self._base_url and self._api_key and self._model)

    def _urllib_transport(
        self, url: str, body: bytes, headers: dict[str, str], timeout: float
    ) -> dict[str, Any]:
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310 -- operator-configured provider URL, validated in Settings
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 -- validated in Settings  # noqa: S310
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise RuntimeError(f"LLM provider returned HTTP {exc.code}: {detail}") from exc

    def complete(self, prompt: str, *, timeout: float = 20.0) -> str:
        """Returns the model's reply text for a single-user prompt."""
        if not self.configured:
            raise RuntimeError("LLM provider is not configured")
        payload = {
            "model": self._model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2,
        }
        data = self._transport(
            f"{self._base_url}/chat/completions",
            json.dumps(payload).encode("utf-8"),
            {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._api_key}",
            },
            timeout,
        )
        choices = data.get("choices") or []
        if not choices:
            raise RuntimeError("LLM provider returned no choices")
        content = (choices[0].get("message") or {}).get("content") or ""
        text = str(content).strip()
        if not text:
            raise RuntimeError("LLM provider returned empty content")
        return text

    def digest(self, series: dict[str, Any], summary: dict[str, Any]) -> dict[str, Any]:
        """Returns an LLM digest when configured, else the deterministic one."""
        if not self.configured:
            return {
                "source": "rules",
                "model": None,
                "text": deterministic_digest(series, summary),
            }
        try:
            text = self.complete(build_digest_prompt(series, summary))
            return {"source": "llm", "model": self._model, "text": text}
        except Exception:
            # Never let a provider outage break insights: rules still answer.
            return {
                "source": "rules-fallback",
                "model": self._model,
                "text": deterministic_digest(series, summary),
            }
