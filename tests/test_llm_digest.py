from __future__ import annotations

import json
import unittest

from testbench.app import TestBenchService
from testbench.config import ConfigError, Settings
from testbench.insights import build_digest_prompt, deterministic_digest, summarize
from testbench.llm import LlmDigestClient


def _settings(**overrides: object) -> Settings:
    kwargs: dict[str, object] = {
        "env": "production",
        "debug": False,
        "host": "127.0.0.1",
        "port": 8080,
        "admin_token": "a" * 40,
        "webhook_secret": "w" * 40,
        "api_key_pepper": "p" * 40,
        "db_path": ":memory:",
        "rate_limit_per_min": 100,
    }
    kwargs.update(overrides)
    return Settings(**kwargs)  # type: ignore[arg-type]


def _series() -> dict[str, object]:
    return {
        "project_slug": "mibicc",
        "days": [f"2026-12-{d:02d}" for d in range(1, 15)],
        "feedback_counts": [10] * 14,
        "avg_satisfaction": [4.5] * 14,
        "issue_free_pct": [90.0] * 14,
        "error_counts": [1] * 13 + [50],
        "test_passed": [20] * 14,
        "test_failed": [0] * 14,
        "pass_rate_pct": [100.0] * 14,
    }


def _fake_ok(url: str, body: bytes, headers: dict[str, str], timeout: float) -> dict[str, object]:
    payload = json.loads(body)
    assert payload["model"] == "test-model"
    assert headers["Authorization"] == "Bearer test-key"
    assert "/chat/completions" in url
    assert "Error spike" in payload["messages"][0]["content"]
    return {"choices": [{"message": {"content": "Spike day: errors jumped. Watch deploys."}}]}


def _fake_down(url: str, body: bytes, headers: dict[str, str], timeout: float) -> dict[str, object]:
    raise RuntimeError("provider unavailable")


class LlmDigestTests(unittest.TestCase):
    def test_unconfigured_uses_deterministic_digest(self) -> None:
        client = LlmDigestClient(_settings())
        self.assertFalse(client.configured)
        series = _series()
        out = client.digest(series, summarize(series))
        self.assertEqual(out["source"], "rules")
        self.assertIsNone(out["model"])
        self.assertIn("mibicc", out["text"])

    def test_configured_client_calls_chat_completions(self) -> None:
        settings = _settings(
            llm_base_url="https://llm.example.com/v1",
            llm_api_key="test-key",
            llm_model="test-model",
        )
        client = LlmDigestClient(settings, transport=_fake_ok)
        self.assertTrue(client.configured)
        out = client.digest(_series(), summarize(_series()))
        self.assertEqual(out["source"], "llm")
        self.assertEqual(out["model"], "test-model")
        self.assertIn("Spike day", out["text"])

    def test_provider_failure_falls_back_to_rules(self) -> None:
        settings = _settings(
            llm_base_url="https://llm.example.com/v1",
            llm_api_key="test-key",
            llm_model="test-model",
        )
        client = LlmDigestClient(settings, transport=_fake_down)
        series = _series()
        out = client.digest(series, summarize(series))
        self.assertEqual(out["source"], "rules-fallback")
        self.assertEqual(out["text"], deterministic_digest(series, summarize(series)))

    def test_config_validation_for_llm(self) -> None:
        with self.assertRaises(ConfigError):
            _settings(llm_base_url="ftp://llm.example.com/v1", llm_api_key="k", llm_model="m")
        with self.assertRaises(ConfigError):
            _settings(llm_base_url="https://llm.example.com/v1")  # key+model missing
        ok = _settings(
            llm_base_url="https://llm.example.com/v1/",
            llm_api_key="test-key",
            llm_model="test-model",
        )
        self.assertEqual(ok.llm_base_url, "https://llm.example.com/v1")

    def test_digest_prompt_contains_only_rule_facts(self) -> None:
        series = _series()
        prompt = build_digest_prompt(series, summarize(series))
        self.assertIn("Error spike", prompt)
        self.assertNotIn("comment", prompt.lower())

    def test_digest_endpoint_requires_admin(self) -> None:
        settings = _settings()
        svc = TestBenchService(settings)
        admin_hdrs = {"Authorization": f"Bearer {settings.admin_token}"}
        svc.handle(
            "POST",
            "/v1/admin/projects",
            headers=admin_hdrs,
            body=b'{"slug":"mibicc","name":"mibicc"}',
        )
        self.assertEqual(
            svc.handle("GET", "/v1/admin/insights/digest?project=mibicc")[0], 401
        )
        status, _, raw = svc.handle(
            "GET",
            "/v1/admin/insights/digest?project=mibicc&days=14",
            headers=admin_hdrs,
        )
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertEqual(data["digest"]["source"], "rules")
        self.assertIn("anomalies", data)
