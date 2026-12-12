from __future__ import annotations

import logging
import time
import unittest

from testbench.config import ConfigError, Settings
from testbench.outbox import CircuitBreaker, OutboxDispatcher
from testbench.security import (
    InputError,
    RateLimitError,
    RedactingFilter,
    SlidingWindowRateLimiter,
    escape_html,
    sanitize_slug,
    sanitize_text,
    sign_webhook,
    verify_webhook,
)
from testbench.storage import ConflictError, PulseRepository


class SecurityAndOutboxTests(unittest.TestCase):
    """Verifies fail-closed config, input sanitization, outbox backoff, circuit breaker, and DLQ."""

    def test_settings_fail_closed_in_production(self) -> None:
        env = {
            "TESTBENCH_ENV": "production",
            "TESTBENCH_DEBUG": "true",
            "TESTBENCH_ADMIN_TOKEN": "a" * 40,
            "TESTBENCH_WEBHOOK_SECRET": "w" * 40,
            "TESTBENCH_API_KEY_PEPPER": "p" * 40,
        }
        with self.assertRaises(ConfigError):
            Settings.from_env(env)

        weak_secret = "-".join(["replace", "with", "short"])
        weak = dict(env, TESTBENCH_DEBUG="false", TESTBENCH_WEBHOOK_SECRET=weak_secret)
        with self.assertRaises(ConfigError):
            Settings.from_env(weak)

        valid = Settings.from_env(dict(env, TESTBENCH_DEBUG="false"))
        self.assertFalse(valid.debug)

    def test_sanitization_xss_and_redaction(self) -> None:
        self.assertEqual(sanitize_slug("Mibicc-Core"), "mibicc-core")
        with self.assertRaises(InputError):
            sanitize_slug("../admin")

        self.assertEqual(sanitize_text("ok\x00\x07 line\n", 50), "ok line")
        self.assertEqual(escape_html('<img src=x onerror="alert(1)">'), "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;")

        rec = logging.LogRecord("testbench", logging.INFO, "", 1, "token=tb_ing_secretvalue", (), None)
        RedactingFilter().filter(rec)
        self.assertNotIn("tb_ing_secretvalue", rec.msg)

    def test_webhook_hmac_and_rate_limiter(self) -> None:
        payload = b'{"event":"test"}'
        ts, sig = sign_webhook(payload, "s" * 40, timestamp=1_700_000_000)
        self.assertTrue(verify_webhook(payload, "s" * 40, ts, sig, now=1_700_000_120))
        self.assertFalse(verify_webhook(payload, "s" * 40, ts, sig, now=1_700_000_600))

        limiter = SlidingWindowRateLimiter(2, window_seconds=60)
        self.assertEqual(limiter.check("u1", now=10.0), 1)
        self.assertEqual(limiter.check("u1", now=11.0), 0)
        with self.assertRaises(RateLimitError):
            limiter.check("u1", now=12.0)
        self.assertEqual(limiter.check("u1", now=72.0), 1)

    def test_outbox_backoff_dlq_and_replay(self) -> None:
        repo = PulseRepository(":memory:", pepper="p" * 40)
        repo.create_project("mibicc", "mibicc Compiler")
        repo.record_feedback("mibicc", 5, True, True, "Clean build!", "0.19.0")

        should_fail = True
        delivered_headers: list[dict[str, str]] = []

        def fake_sender(_topic: str, _body: bytes, hdrs: dict[str, str]) -> None:
            if should_fail:
                raise ConnectionError("downstream timeout")
            delivered_headers.append(hdrs)

        dispatcher = OutboxDispatcher(
            repo,
            "w" * 40,
            sender=fake_sender,
            base_backoff_seconds=1.0,
            breaker=CircuitBreaker(failure_threshold=10),
        )

        now = time.time() + 1.0
        self.assertEqual(dispatcher.process_due(now=now)["retried"], 1)
        self.assertEqual(dispatcher.process_due(now=now + 2.0)["retried"], 1)
        self.assertEqual(dispatcher.process_due(now=now + 10.0)["dead_lettered"], 1)

        dlq = repo.list_dlq()
        self.assertEqual(len(dlq), 1)
        evt_id = str(dlq[0]["id"])

        should_fail = False
        repo.replay_dlq_event(evt_id)
        self.assertEqual(repo.list_dlq(), [])
        res = dispatcher.process_due(now=now + 20.0)
        self.assertEqual(res["delivered"], 1)
        self.assertTrue(delivered_headers[0]["X-TestBench-Signature"].startswith("v1="))

    def test_optimistic_locking_rejects_stale_version(self) -> None:
        repo = PulseRepository(":memory:", pepper="p" * 40)
        repo.create_project("foresteye", "ForestEye")
        fb = repo.record_feedback("foresteye", 4, False, True, "Needs faster GeoTIFF check", "0.1.0")
        fb_id = str(fb["id"])

        updated = repo.update_feedback_status(fb_id, "acknowledged", expected_version=1)
        self.assertEqual(updated["version"], 2)
        with self.assertRaises(ConflictError):
            repo.update_feedback_status(fb_id, "resolved", expected_version=1)
