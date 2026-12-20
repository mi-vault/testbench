from __future__ import annotations

import json
import unittest

from testbench.app import TestBenchService
from testbench.config import Settings
from testbench.insights import detect_anomalies


def _series(**overrides: object) -> dict[str, object]:
    days = [f"2026-12-{d:02d}" for d in range(1, 22)]
    base: dict[str, object] = {
        "project_slug": "mibicc",
        "days": days,
        "feedback_counts": [10] * 21,
        "avg_satisfaction": [4.5] * 21,
        "issue_free_pct": [90.0] * 21,
        "error_counts": [1] * 21,
        "test_passed": [20] * 21,
        "test_failed": [0] * 21,
        "pass_rate_pct": [100.0] * 21,
    }
    base.update(overrides)
    return base


class DetectAnomaliesTests(unittest.TestCase):
    def test_flat_series_has_no_anomalies(self) -> None:
        self.assertEqual(detect_anomalies(_series()), [])

    def test_error_spike_is_flagged_with_evidence(self) -> None:
        errors = [1] * 14 + [40] + [1] * 6
        anomalies = detect_anomalies(_series(error_counts=errors))
        self.assertEqual(len(anomalies), 1)
        self.assertEqual(anomalies[0]["metric"], "error_counts")
        self.assertEqual(anomalies[0]["day"], "2026-12-15")
        self.assertEqual(anomalies[0]["value"], 40)
        self.assertIn("Error spike", anomalies[0]["message"])

    def test_small_error_blips_do_not_flag(self) -> None:
        errors = [1, 2, 0, 1, 2, 1, 0, 2, 1, 2, 0, 1, 2, 1, 3, 1, 2, 1, 0, 2, 1]
        self.assertEqual(detect_anomalies(_series(error_counts=errors)), [])

    def test_satisfaction_drop_flags_only_with_feedback(self) -> None:
        sat = [4.5] * 14 + [3.2] + [4.5] * 6
        anomalies = detect_anomalies(_series(avg_satisfaction=sat))
        self.assertEqual([a["metric"] for a in anomalies], ["avg_satisfaction"])

        silent = _series(avg_satisfaction=sat, feedback_counts=[10] * 14 + [0] + [10] * 6)
        self.assertEqual(detect_anomalies(silent), [])

    def test_pass_rate_drop_flags_only_when_tests_ran(self) -> None:
        rates = [100.0] * 14 + [60.0] + [100.0] * 6
        anomalies = detect_anomalies(_series(pass_rate_pct=rates))
        self.assertEqual([a["metric"] for a in anomalies], ["pass_rate_pct"])

        no_runs = _series(pass_rate_pct=rates, test_passed=[20] * 14 + [0] + [20] * 6)
        self.assertEqual(detect_anomalies(no_runs), [])

    def test_first_week_never_flags(self) -> None:
        errors = [99] + [1] * 20
        self.assertEqual(detect_anomalies(_series(error_counts=errors)), [])


class InsightsEndpointTests(unittest.TestCase):
    def _settings(self) -> Settings:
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

    def test_anomalies_endpoint_requires_admin_and_validates(self) -> None:
        settings = self._settings()
        svc = TestBenchService(settings)
        admin_hdrs = {"Authorization": f"Bearer {settings.admin_token}"}
        svc.handle(
            "POST",
            "/v1/admin/projects",
            headers=admin_hdrs,
            body=b'{"slug":"mibicc","name":"mibicc"}',
        )

        self.assertEqual(
            svc.handle("GET", "/v1/admin/insights/anomalies?project=mibicc")[0], 401
        )
        self.assertEqual(
            svc.handle("GET", "/v1/admin/insights/anomalies", headers=admin_hdrs)[0], 400
        )
        self.assertEqual(
            svc.handle(
                "GET",
                "/v1/admin/insights/anomalies?project=mibicc&days=999",
                headers=admin_hdrs,
            )[0],
            400,
        )
        status, _, raw = svc.handle(
            "GET",
            "/v1/admin/insights/anomalies?project=mibicc&days=14",
            headers=admin_hdrs,
        )
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertIn("anomalies", data)
        self.assertEqual(data["anomaly_count"], len(data["anomalies"]))
