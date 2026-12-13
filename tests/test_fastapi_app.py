from __future__ import annotations

import threading
import unittest

try:
    from fastapi.testclient import TestClient

    from testbench.app import create_fastapi_app
except ImportError:  # stdlib-only environments (pip install -e ".[api]" to run)
    TestClient = None  # type: ignore[assignment,misc]

from testbench.config import Settings


def _make_settings() -> Settings:
    """Creates production-strict Settings for FastAPI tests."""
    return Settings(
        env="production",
        debug=False,
        host="127.0.0.1",
        port=8080,
        admin_token="a" * 40,
        webhook_secret="w" * 40,
        api_key_pepper="p" * 40,
        db_path=":memory:",
        rate_limit_per_min=200,
    )


@unittest.skipUnless(TestClient is not None, "fastapi not installed (pip install -e \".[api]\")")
class FastApiAppTests(unittest.TestCase):
    """Verifies the production ASGI path: routes, guards, no docs in prod."""

    def test_routes_guards_and_no_docs_in_production(self) -> None:
        settings = _make_settings()
        client = TestClient(create_fastapi_app(settings), raise_server_exceptions=False)

        health = client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json(), {"status": "ok", "service": "testbench"})
        self.assertEqual(health.headers.get("x-content-type-options"), "nosniff")

        self.assertEqual(client.get("/v1/admin/audit").status_code, 401)
        self.assertEqual(client.get("/docs").status_code, 404)

        created = client.post(
            "/v1/admin/projects",
            json={"slug": "mibicc", "name": "mibicc"},
            headers={"Authorization": f"Bearer {settings.admin_token}"},
        )
        self.assertEqual(created.status_code, 201)
        token = created.json()["ingest_token"]

        feedback = client.post(
            "/v1/feedback",
            json={
                "project_slug": "mibicc",
                "satisfaction": 5,
                "no_issues": True,
                "liked": True,
            },
            headers={"X-Ingest-Token": token},
        )
        self.assertEqual(feedback.status_code, 201)

        summary = client.get("/v1/projects/mibicc/summary")
        self.assertEqual(summary.status_code, 200)
        self.assertEqual(summary.json()["total_feedback"], 1)

    def test_concurrent_dispatch_via_threadpool(self) -> None:
        """Concurrent requests complete correctly off the event loop."""
        settings = _make_settings()
        app = create_fastapi_app(settings)

        with TestClient(app, raise_server_exceptions=False) as client:
            token = client.post(
                "/v1/admin/projects",
                json={"slug": "mibicc", "name": "mibicc"},
                headers={"Authorization": f"Bearer {settings.admin_token}"},
            ).json()["ingest_token"]

        statuses: list[int] = []
        lock = threading.Lock()

        def submit(idx: int) -> None:
            with TestClient(app, raise_server_exceptions=False) as client:
                resp = client.post(
                    "/v1/feedback",
                    json={
                        "project_slug": "mibicc",
                        "satisfaction": 5,
                        "no_issues": True,
                        "liked": True,
                    },
                    headers={"X-Ingest-Token": token},
                )
            with lock:
                statuses.append(resp.status_code)

        threads = [threading.Thread(target=submit, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(statuses, [201] * 8)
        with TestClient(app, raise_server_exceptions=False) as client:
            summary = client.get("/v1/projects/mibicc/summary")
        self.assertEqual(summary.json()["total_feedback"], 8)
