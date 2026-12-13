from __future__ import annotations

import json
import unittest

from testbench.app import TestBenchService
from testbench.config import Settings


def _make_settings() -> Settings:
    """Creates production-strict Settings for test-run ingest tests."""
    return Settings(
        env="production",
        debug=False,
        host="127.0.0.1",
        port=8080,
        admin_token="a" * 40,
        webhook_secret="w" * 40,
        api_key_pepper="p" * 40,
        db_path=":memory:",
        rate_limit_per_min=100,
    )


def _create_project(svc: TestBenchService, settings: Settings) -> str:
    status, _, body = svc.handle(
        "POST",
        "/v1/admin/projects",
        headers={"Authorization": f"Bearer {settings.admin_token}"},
        body=b'{"slug":"mibicc","name":"mibicc"}',
    )
    assert status == 201, body
    return str(json.loads(body)["ingest_token"])


class TestRunIngestTests(unittest.TestCase):
    """Verifies test-run ingest, idempotent replay, aggregates, and validation."""

    def test_ingest_idempotent_replay_and_report(self) -> None:
        settings = _make_settings()
        svc = TestBenchService(settings)
        token = _create_project(svc, settings)
        admin_hdrs = {"Authorization": f"Bearer {settings.admin_token}"}

        def submit(payload: dict[str, object], key: str | None = None) -> tuple[int, dict[str, str], bytes]:
            hdrs = {"X-Ingest-Token": token}
            if key:
                hdrs["Idempotency-Key"] = key
            return svc.handle("POST", "/v1/test-runs", headers=hdrs, body=json.dumps(payload).encode())

        passed = {
            "project_slug": "mibicc",
            "suite": "self-host",
            "test_name": "test_hello",
            "status": "PASSED",
            "duration_ms": 120,
            "commit_sha": "abc1234",
            "ci_url": "https://ci.example.com/run/1",
        }
        st, _, _ = submit(passed)
        self.assertEqual(st, 201)
        st, _, _ = submit({**passed, "test_name": "test_arith", "duration_ms": 80})
        self.assertEqual(st, 201)

        failed = {
            "project_slug": "mibicc",
            "suite": "self-host",
            "test_name": "test_macro",
            "status": "failed",
            "duration_ms": 250,
            "commit_sha": "abc1234",
            "message": "assert failed, sent Bearer sekret123",
        }
        first_st, _, first_body = submit(failed, key="run-1")
        replay_st, replay_hdrs, replay_body = submit(failed, key="run-1")
        self.assertEqual(first_st, 201)
        self.assertEqual(replay_st, 201)
        self.assertEqual(replay_hdrs.get("X-Idempotent-Replay"), "true")
        self.assertEqual(json.loads(first_body)["id"], json.loads(replay_body)["id"])

        rep_st, _, rep_raw = svc.handle("GET", "/v1/admin/reports/mibicc", headers=admin_hdrs)
        self.assertEqual(rep_st, 200)
        rep = json.loads(rep_raw)
        self.assertEqual(rep["test_summary"]["total_runs"], 3)
        self.assertEqual(rep["test_summary"]["passed"], 2)
        self.assertEqual(rep["test_summary"]["failed"], 1)
        self.assertEqual(rep["test_summary"]["pass_rate_pct"], 66.67)
        self.assertEqual(rep["recent_test_runs"][0]["test_name"], "test_macro")
        self.assertNotIn("sekret123", rep["recent_test_runs"][0]["message"])
        self.assertIn("[REDACTED]", rep["recent_test_runs"][0]["message"])

        html_st, _, html_raw = svc.handle(
            "GET", "/v1/admin/reports/mibicc?format=html", headers=admin_hdrs
        )
        self.assertEqual(html_st, 200)
        self.assertIn("test_macro", html_raw.decode("utf-8"))

    def test_validation_rejects_bad_runs(self) -> None:
        settings = _make_settings()
        svc = TestBenchService(settings)
        token = _create_project(svc, settings)
        base = {
            "project_slug": "mibicc",
            "suite": "s",
            "test_name": "t",
            "status": "passed",
            "duration_ms": 10,
        }
        hdrs = {"X-Ingest-Token": token}

        def post(payload: dict[str, object], headers: dict[str, str] = hdrs) -> int:
            return svc.handle("POST", "/v1/test-runs", headers=headers, body=json.dumps(payload).encode())[0]

        self.assertEqual(post(base), 201)
        self.assertEqual(post({**base, "status": "unknown"}), 400)
        self.assertEqual(post({**base, "duration_ms": -1}), 400)
        self.assertEqual(post({**base, "duration_ms": True}), 400)
        self.assertEqual(post({**base, "suite": ""}), 400)
        self.assertEqual(post({**base, "ci_url": "ftp://ci.example.com/x"}), 400)
        self.assertEqual(post(base, headers={}), 401)

    def test_error_fingerprint_normalization_clusters_together(self) -> None:
        """Same bug shape with different volatile values forms one cluster."""
        settings = _make_settings()
        svc = TestBenchService(settings)
        token = _create_project(svc, settings)
        admin_hdrs = {"Authorization": f"Bearer {settings.admin_token}"}
        fingerprints = []
        for message in (
            "login failed for user 12345 at 0xDEADBEEF",
            "login failed for user 987 at 0x1234ABCD",
        ):
            body = json.dumps(
                {
                    "project_slug": "mibicc",
                    "error_code": "auth-fail",
                    "message": message,
                    "severity": "medium",
                }
            ).encode()
            st, _, resp = svc.handle(
                "POST", "/v1/errors", headers={"X-Ingest-Token": token}, body=body
            )
            self.assertEqual(st, 201)
            fingerprints.append(json.loads(resp)["fingerprint"])
        self.assertEqual(fingerprints[0], fingerprints[1])

        _, _, rep_raw = svc.handle("GET", "/v1/admin/reports/mibicc", headers=admin_hdrs)
        clusters = json.loads(rep_raw)["error_clusters"]
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["occurrences"], 2)
