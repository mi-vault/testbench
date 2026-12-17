from __future__ import annotations

import json
import unittest

from testbench.app import TestBenchService
from testbench.config import Settings


def _make_settings() -> Settings:
    """Creates production-strict Settings for dashboard tests."""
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


class DashboardTests(unittest.TestCase):
    """Verifies timeseries endpoint gating/series and static dashboard serving."""

    def _service_with_data(self) -> tuple[TestBenchService, str, dict[str, str]]:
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
        svc.repo.record_feedback("mibicc", 5, True, True, "great", "1.0")
        svc.repo.record_feedback("mibicc", 3, False, False, "meh", "1.0")
        svc.repo.record_error("mibicc", "boom", "crash", "production", "1.0", "high")
        svc.repo.record_test_run("mibicc", "suite", "test_a", "passed", 10, "abc1234", "", "")
        svc.repo.record_test_run("mibicc", "suite", "test_b", "failed", 20, "abc1234", "", "nope")
        return svc, token, admin_hdrs

    def test_timeseries_requires_admin_and_returns_series(self) -> None:
        svc, _token, admin_hdrs = self._service_with_data()

        unauth = svc.handle("GET", "/v1/admin/stats/timeseries?project=mibicc&days=7")
        self.assertEqual(unauth[0], 401)

        status, _, raw = svc.handle(
            "GET", "/v1/admin/stats/timeseries?project=mibicc&days=7", headers=admin_hdrs
        )
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertEqual(len(data["days"]), 7)
        self.assertEqual(sum(data["feedback_counts"]), 2)
        self.assertEqual(sum(data["error_counts"]), 1)
        self.assertEqual(sum(data["test_passed"]), 1)
        self.assertEqual(sum(data["test_failed"]), 1)
        self.assertEqual(data["pass_rate_pct"][-1], 50.0)

    def test_timeseries_validation(self) -> None:
        svc, _token, admin_hdrs = self._service_with_data()
        self.assertEqual(
            svc.handle("GET", "/v1/admin/stats/timeseries?days=7", headers=admin_hdrs)[0], 400
        )
        self.assertEqual(
            svc.handle(
                "GET",
                "/v1/admin/stats/timeseries?project=mibicc&days=abc",
                headers=admin_hdrs,
            )[0],
            400,
        )
        self.assertEqual(
            svc.handle(
                "GET",
                "/v1/admin/stats/timeseries?project=mibicc&days=999",
                headers=admin_hdrs,
            )[0],
            400,
        )
        self.assertEqual(
            svc.handle(
                "GET",
                "/v1/admin/stats/timeseries?project=nope&days=7",
                headers=admin_hdrs,
            )[0],
            404,
        )

    def test_dashboard_assets_served_safely(self) -> None:
        svc = TestBenchService(_make_settings())

        status, hdrs, body = svc.handle("GET", "/dashboard")
        self.assertEqual(status, 200)
        self.assertIn("text/html", hdrs["Content-Type"])
        self.assertIn(b'id="token"', body)
        self.assertIn("connect-src 'self'", hdrs["Content-Security-Policy"])

        status, hdrs, body = svc.handle("GET", "/dashboard/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", hdrs["Content-Type"])
        self.assertIn(b"timeseries", body)

        status, hdrs, _ = svc.handle("GET", "/dashboard/styles.css")
        self.assertEqual(status, 200)
        self.assertIn("text/css", hdrs["Content-Type"])

        self.assertEqual(svc.handle("GET", "/dashboard/../config.py")[0], 404)
        self.assertEqual(svc.handle("GET", "/dashboard/secret.txt")[0], 404)
