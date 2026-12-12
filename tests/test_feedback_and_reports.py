from __future__ import annotations

import json
import unittest

from testbench.app import TestBenchService
from testbench.config import Settings
from testbench.security import SECURITY_HEADERS


def _make_settings(rate_limit: int = 20) -> Settings:
    """Creates production-strict Settings for HTTP integration tests."""
    return Settings(
        env="production",
        debug=False,
        host="127.0.0.1",
        port=8080,
        admin_token="a" * 40,
        webhook_secret="w" * 40,
        api_key_pepper="p" * 40,
        db_path=":memory:",
        rate_limit_per_min=rate_limit,
    )


class FeedbackAndReportsTests(unittest.TestCase):
    """Verifies public intake, admin isolation, acclimation analytics, SSE, and XSS protection."""

    def test_end_to_end_testing_workflow_and_admin_isolation(self) -> None:
        settings = _make_settings()
        svc = TestBenchService(settings)
        admin_hdrs = {"Authorization": f"Bearer {settings.admin_token}"}

        s, hdrs, body = svc.handle("GET", "/health")
        self.assertEqual(s, 200)
        for key, val in SECURITY_HEADERS.items():
            self.assertEqual(hdrs[key], val)
        self.assertEqual(json.loads(body), {"status": "ok", "service": "testbench"})

        self.assertEqual(svc.handle("POST", "/v1/admin/projects", body=b'{"slug":"mibicc","name":"mibicc"}')[0], 401)
        self.assertEqual(svc.handle("GET", "/v1/admin/reports/mibicc")[0], 401)
        self.assertEqual(svc.handle("GET", "/v1/admin/dlq")[0], 401)

        proj_status, _, proj_body = svc.handle(
            "POST",
            "/v1/admin/projects",
            headers=admin_hdrs,
            body=b'{"slug":"mibicc","name":"mibicc C99 Compiler"}',
        )
        self.assertEqual(proj_status, 201)
        ingest_token = json.loads(proj_body)["ingest_token"]
        self.assertTrue(ingest_token.startswith("tb_ing_"))

        # Ingest without valid project token must fail
        unauth_fb = json.dumps({"project_slug": "mibicc", "satisfaction": 5, "no_issues": True, "liked": True}).encode()
        self.assertEqual(svc.handle("POST", "/v1/feedback", body=unauth_fb)[0], 401)

        # Submit 5 positive issue-free tester reports + XSS attempt comment on #1
        for idx in range(5):
            comment = '<script>alert("xss")</script>' if idx == 0 else f"Smooth self-host run #{idx}"
            payload = json.dumps(
                {
                    "project_slug": "mibicc",
                    "satisfaction": 5 if idx < 4 else 4,
                    "no_issues": True,
                    "liked": True,
                    "comment": comment,
                    "app_version": "0.19.0",
                }
            ).encode("utf-8")
            fb_hdrs = {
                "X-Ingest-Token": ingest_token,
                "X-Client-ID": f"tester-{idx}",
                "Idempotency-Key": f"idem-{idx}",
            }
            st, _, _ = svc.handle("POST", "/v1/feedback", headers=fb_hdrs, body=payload)
            self.assertEqual(st, 201)

        # Duplicate replay returns cached result with replay header; mismatched payload returns 409
        replay_st, replay_hdrs, _ = svc.handle(
            "POST",
            "/v1/feedback",
            headers={"X-Ingest-Token": ingest_token, "X-Client-ID": "tester-1", "Idempotency-Key": "idem-1"},
            body=json.dumps(
                {
                    "project_slug": "mibicc",
                    "satisfaction": 5,
                    "no_issues": True,
                    "liked": True,
                    "comment": "Smooth self-host run #1",
                    "app_version": "0.19.0",
                }
            ).encode("utf-8"),
        )
        self.assertEqual(replay_st, 201)
        self.assertEqual(replay_hdrs.get("X-Idempotent-Replay"), "true")
        self.assertEqual(
            svc.handle(
                "POST",
                "/v1/feedback",
                headers={"X-Ingest-Token": ingest_token, "Idempotency-Key": "idem-1"},
                body=b'{"project_slug":"mibicc","satisfaction":1,"no_issues":false}',
            )[0],
            409,
        )

        # Record 2 grouped errors and verify admin report clusters + postmortem + XSS-safe HTML export
        for _ in range(2):
            err_body = json.dumps(
                {
                    "project_slug": "mibicc",
                    "error_code": "pp-macro-fail",
                    "message": "Unhandled token paste edge case",
                    "environment": "staging",
                    "severity": "high",
                    "app_version": "0.19.0",
                }
            ).encode("utf-8")
            self.assertEqual(
                svc.handle("POST", "/v1/errors", headers={"X-Ingest-Token": ingest_token}, body=err_body)[0],
                201,
            )

        # Public summary returns aggregate KPIs only (no raw comments or error messages)
        pub_st, _, pub_raw = svc.handle("GET", "/v1/projects/mibicc/summary")
        self.assertEqual(pub_st, 200)
        pub = json.loads(pub_raw)
        self.assertEqual(pub["total_feedback"], 5)
        self.assertEqual(pub["issue_free_pct"], 100.0)
        self.assertEqual(pub["likes_count"], 5)
        self.assertTrue(pub["user_acclaimed"])
        self.assertNotIn("Unhandled token paste", pub_raw.decode("utf-8"))
        self.assertNotIn("Smooth self-host", pub_raw.decode("utf-8"))

        # Admin postmortem + full JSON report + escaped HTML report + SSE stream
        pm_body = json.dumps(
            {
                "project_slug": "mibicc",
                "title": "Macro paste edge case",
                "root_cause": "Missing EOF guard",
                "action_items": "Add regression case to test.sh",
                "severity": "high",
            }
        ).encode("utf-8")
        self.assertEqual(svc.handle("POST", "/v1/admin/postmortems", headers=admin_hdrs, body=pm_body)[0], 201)

        rep_st, _, rep_raw = svc.handle("GET", "/v1/admin/reports/mibicc", headers=admin_hdrs)
        self.assertEqual(rep_st, 200)
        rep = json.loads(rep_raw)
        self.assertEqual(rep["error_clusters"][0]["occurrences"], 2)
        self.assertEqual(len(rep["postmortems"]), 1)

        html_st, html_hdrs, html_raw = svc.handle("GET", "/v1/admin/reports/mibicc?format=html", headers=admin_hdrs)
        self.assertEqual(html_st, 200)
        self.assertEqual(html_hdrs["Content-Type"], "text/html; charset=utf-8")
        html_str = html_raw.decode("utf-8")
        self.assertNotIn("<script>", html_str)
        self.assertIn("&lt;script&gt;", html_str)

        sse_st, sse_hdrs, sse_raw = svc.handle("GET", "/v1/admin/stream", headers=admin_hdrs)
        self.assertEqual(sse_st, 200)
        self.assertEqual(sse_hdrs["Content-Type"], "text/event-stream; charset=utf-8")
        self.assertIn("event: feedback.created", sse_raw.decode("utf-8"))

    def test_error_idempotency_replay(self) -> None:
        """Err ingest honors Idempotency-Key: replay returns same id, one record stored."""
        settings = _make_settings()
        svc = TestBenchService(settings)
        admin_hdrs = {"Authorization": f"Bearer {settings.admin_token}"}
        _, _, created = svc.handle(
            "POST",
            "/v1/admin/projects",
            headers=admin_hdrs,
            body=b'{"slug":"mibicc","name":"mibicc"}',
        )
        token = json.loads(created)["ingest_token"]
        body = json.dumps(
            {
                "project_slug": "mibicc",
                "error_code": "auth-fail",
                "message": "login blew up",
                "severity": "medium",
            }
        ).encode()
        hdrs = {"X-Ingest-Token": token, "Idempotency-Key": "err-1"}
        first_st, _, first_body = svc.handle("POST", "/v1/errors", headers=hdrs, body=body)
        replay_st, replay_hdrs, replay_body = svc.handle("POST", "/v1/errors", headers=hdrs, body=body)
        self.assertEqual(first_st, 201)
        self.assertEqual(replay_st, 201)
        self.assertEqual(replay_hdrs.get("X-Idempotent-Replay"), "true")
        self.assertEqual(json.loads(first_body)["id"], json.loads(replay_body)["id"])

        _, _, summary_raw = svc.handle("GET", "/v1/projects/mibicc/summary")
        self.assertEqual(json.loads(summary_raw)["total_errors"], 1)

        other = json.dumps(
            {"project_slug": "mibicc", "error_code": "other", "message": "different"}
        ).encode()
        self.assertEqual(svc.handle("POST", "/v1/errors", headers=hdrs, body=other)[0], 409)

    def test_public_summary_is_rate_limited(self) -> None:
        """Public summary enforces the per-client rate limit (429 over quota)."""
        settings = _make_settings(rate_limit=2)
        svc = TestBenchService(settings)
        admin_hdrs = {"Authorization": f"Bearer {settings.admin_token}"}
        svc.handle(
            "POST",
            "/v1/admin/projects",
            headers=admin_hdrs,
            body=b'{"slug":"mibicc","name":"mibicc"}',
        )
        hdrs = {"X-Client-ID": "summary-tester"}
        self.assertEqual(svc.handle("GET", "/v1/projects/mibicc/summary", headers=hdrs)[0], 200)
        self.assertEqual(svc.handle("GET", "/v1/projects/mibicc/summary", headers=hdrs)[0], 200)
        self.assertEqual(svc.handle("GET", "/v1/projects/mibicc/summary", headers=hdrs)[0], 429)
