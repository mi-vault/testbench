from __future__ import annotations

import http.client
import json
import threading
import unittest

from testbench.app import TestBenchService
from testbench.config import ConfigError, Settings
from testbench.security import client_identity
from testbench.server import create_http_server


def _make_settings(**overrides: object) -> Settings:
    kwargs: dict[str, object] = {
        "env": "production",
        "debug": False,
        "host": "127.0.0.1",
        "port": 0,
        "admin_token": "a" * 40,
        "webhook_secret": "w" * 40,
        "api_key_pepper": "p" * 40,
        "db_path": ":memory:",
        "rate_limit_per_min": 200,
    }
    kwargs.update(overrides)
    return Settings(**kwargs)  # type: ignore[arg-type]


def _create_project(svc: TestBenchService, settings: Settings) -> str:
    status, _, body = svc.handle(
        "POST",
        "/v1/admin/projects",
        headers={"Authorization": f"Bearer {settings.admin_token}"},
        body=b'{"slug":"mibicc","name":"mibicc"}',
    )
    assert status == 201, body
    return str(json.loads(body)["ingest_token"])


class Step11aTests(unittest.TestCase):
    def test_concurrent_idempotent_feedback_creates_one_record(self) -> None:
        """8 concurrent retries with one key -> one record, same id for all."""
        settings = _make_settings()
        svc = TestBenchService(settings)
        token = _create_project(svc, settings)
        payload = json.dumps(
            {"project_slug": "mibicc", "satisfaction": 5, "no_issues": True, "liked": True}
        ).encode()
        hdrs = {"X-Ingest-Token": token, "Idempotency-Key": "race-1"}
        results: list[tuple[int, bytes]] = []
        lock = threading.Lock()

        def submit() -> None:
            status, _, body = svc.handle("POST", "/v1/feedback", headers=hdrs, body=payload)
            with lock:
                results.append((status, body))

        threads = [threading.Thread(target=submit) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual([s for s, _ in results], [201] * 8)
        self.assertEqual(len({json.loads(b)["id"] for _, b in results}), 1)
        _, _, summary_raw = svc.handle("GET", "/v1/projects/mibicc/summary")
        self.assertEqual(json.loads(summary_raw)["total_feedback"], 1)

    def test_health_degrades_when_db_down(self) -> None:
        svc = TestBenchService(_make_settings())
        status, _, body = svc.handle("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")

        svc.repo.ping = lambda: False  # type: ignore[method-assign]
        status, _, body = svc.handle("GET", "/health")
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(body)["status"], "degraded")

    def test_client_identity_trust_proxy_on_off(self) -> None:
        spoofed = {"X-Client-ID": "victim", "X-Forwarded-For": "6.6.6.6"}
        self.assertEqual(client_identity(spoofed, "203.0.113.9"), "203.0.113.9")
        self.assertEqual(
            client_identity(spoofed, "203.0.113.9", trust_proxy_headers=True), "6.6.6.6"
        )
        bad_ff = {"x-forwarded-for": "not-an-ip"}
        self.assertEqual(
            client_identity(bad_ff, "203.0.113.9", trust_proxy_headers=True), "203.0.113.9"
        )

    def test_config_max_workers_and_trust_proxy(self) -> None:
        with self.assertRaises(ConfigError):
            _make_settings(max_workers=0)
        with self.assertRaises(ConfigError):
            _make_settings(max_workers=513)
        env = {
            "TESTBENCH_ENV": "production",
            "TESTBENCH_DEBUG": "false",
            "TESTBENCH_ADMIN_TOKEN": "a" * 40,
            "TESTBENCH_WEBHOOK_SECRET": "w" * 40,
            "TESTBENCH_API_KEY_PEPPER": "p" * 40,
            "TESTBENCH_TRUST_PROXY_HEADERS": "true",
            "TESTBENCH_MAX_WORKERS": "64",
        }
        parsed = Settings.from_env(env)
        self.assertTrue(parsed.trust_proxy_headers)
        self.assertEqual(parsed.max_workers, 64)

    def test_live_server_keep_alive_and_bounded_pool(self) -> None:
        server = create_http_server(_make_settings(max_workers=4))
        self.assertGreaterEqual(server.request_queue_size, 128)
        self.assertEqual(server._executor._max_workers, 4)  # noqa: SLF001 - own server
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/health")
                resp1 = conn.getresponse()
                self.assertEqual(resp1.status, 200)
                resp1.read()
                conn.request("GET", "/health")
                resp2 = conn.getresponse()
                self.assertEqual(resp2.status, 200)
                self.assertEqual(json.loads(resp2.read())["status"], "ok")
                self.assertNotEqual(resp2.getheader("Connection"), "close")
            finally:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()
