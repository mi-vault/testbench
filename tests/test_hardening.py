from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

from testbench.app import TestBenchService
from testbench.config import Settings
from testbench.security import SECURITY_HEADERS, scrub_secrets
from testbench.server import create_http_server


def _strict_settings() -> Settings:
    """Creates production-strict Settings for HTTP and input hardening tests."""
    return Settings(
        env="production",
        debug=False,
        host="127.0.0.1",
        port=0,
        admin_token="a" * 40,
        webhook_secret="w" * 40,
        api_key_pepper="p" * 40,
        db_path=":memory:",
        rate_limit_per_min=15,
        max_body_bytes=4096,
    )


class PhaseOneHardeningTests(unittest.TestCase):
    """Verifies SSRF blocking, CSRF Content-Type guards, token rotation, audit log, and live HTTP server."""

    def test_ssrf_csrf_type_coercion_and_body_limits(self) -> None:
        settings = _strict_settings()
        svc = TestBenchService(settings)
        admin_hdrs = {"Authorization": f"Bearer {settings.admin_token}"}

        # SSRF internal/loopback webhook URLs must be rejected
        for bad_url in (
            "http://example.com/hook",
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://localhost/internal",
            "https://user:pass@example.com/hook",
        ):
            payload = json.dumps({"slug": "proj-x", "name": "X", "webhook_url": bad_url}).encode()
            st, _, _ = svc.handle("POST", "/v1/admin/projects", headers=admin_hdrs, body=payload)
            self.assertEqual(st, 400, f"Expected 400 for unsafe URL {bad_url}")

        # CSRF Content-Type guard rejects form-encoded POST
        form_hdrs = dict(admin_hdrs, **{"Content-Type": "application/x-www-form-urlencoded"})
        st, _, _ = svc.handle("POST", "/v1/admin/projects", headers=form_hdrs, body=b'{"slug":"x","name":"x"}')
        self.assertEqual(st, 415)

        # Oversized body fails with 413 before JSON decode
        big_body = b'{"slug":"x","name":"' + (b"a" * 5000) + b'"}'
        self.assertEqual(svc.handle("POST", "/v1/admin/projects", headers=admin_hdrs, body=big_body)[0], 413)

        # Non-dict JSON body rejected cleanly with 400 (never 500)
        self.assertEqual(svc.handle("POST", "/v1/admin/projects", headers=admin_hdrs, body=b"[1, 2, 3]")[0], 400)

        # Create valid project and verify strict bool check prevents "false" -> True bug
        _, _, created = svc.handle(
            "POST",
            "/v1/admin/projects",
            headers=admin_hdrs,
            body=b'{"slug":"mibicc","name":"mibicc"}',
        )
        tok1 = json.loads(created)["ingest_token"]
        bad_bool = json.dumps({"project_slug": "mibicc", "satisfaction": 5, "no_issues": "false"}).encode()
        self.assertEqual(
            svc.handle("POST", "/v1/feedback", headers={"X-Ingest-Token": tok1}, body=bad_bool)[0],
            400,
        )

    def test_token_rotation_secret_scrubbing_and_audit_log(self) -> None:
        settings = _strict_settings()
        svc = TestBenchService(settings)
        admin_hdrs = {"Authorization": f"Bearer {settings.admin_token}"}

        _, _, created = svc.handle(
            "POST",
            "/v1/admin/projects",
            headers=admin_hdrs,
            body=b'{"slug":"foresteye","name":"ForestEye"}',
        )
        tok1 = json.loads(created)["ingest_token"]

        # Scrubbed error ingestion masks embedded tokens before saving
        err_payload = json.dumps(
            {
                "project_slug": "foresteye",
                "error_code": "auth-fail",
                "message": "Crash while sending Authorization: Bearer secret_abc123",
                "environment": "production",
                "severity": "medium",
            }
        ).encode()
        self.assertEqual(svc.handle("POST", "/v1/errors", headers={"X-Ingest-Token": tok1}, body=err_payload)[0], 201)
        self.assertNotIn("secret_abc123", scrub_secrets("Bearer secret_abc123"))

        # Rotate ingest token and verify old token is immediately rejected
        rot_st, _, rot_body = svc.handle("POST", "/v1/admin/projects/foresteye/rotate-token", headers=admin_hdrs)
        self.assertEqual(rot_st, 200)
        tok2 = json.loads(rot_body)["ingest_token"]
        self.assertNotEqual(tok1, tok2)

        fb = json.dumps({"project_slug": "foresteye", "satisfaction": 5, "no_issues": True, "liked": True}).encode()
        self.assertEqual(svc.handle("POST", "/v1/feedback", headers={"X-Ingest-Token": tok1}, body=fb)[0], 401)
        self.assertEqual(svc.handle("POST", "/v1/feedback", headers={"X-Ingest-Token": tok2}, body=fb)[0], 201)

        # Audit log tracks admin project creation and token rotation
        aud_st, _, aud_body = svc.handle("GET", "/v1/admin/audit", headers=admin_hdrs)
        self.assertEqual(aud_st, 200)
        actions = [e["action"] for e in json.loads(aud_body)["entries"]]
        self.assertIn("project.created", actions)
        self.assertIn("token.rotated", actions)

    def test_live_http_server_headers_and_auth(self) -> None:
        server = create_http_server(_strict_settings())
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get("Server"), "testbench")
                for hdr_name, expected in SECURITY_HEADERS.items():
                    self.assertEqual(resp.headers.get(hdr_name), expected)
                self.assertEqual(json.loads(resp.read()), {"status": "ok", "service": "testbench"})

            req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/admin/audit", method="GET")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=3)  # noqa: S310 -- localhost test server by design
            self.assertEqual(ctx.exception.code, 401)
        finally:
            server.shutdown()
            server.server_close()

    def test_rate_limit_identity_ignores_spoofed_client_id(self) -> None:
        """Rotating fake X-Client-ID headers cannot evade the per-peer rate limit."""
        settings = Settings(
            env="production",
            debug=False,
            host="127.0.0.1",
            port=0,
            admin_token="a" * 40,
            webhook_secret="w" * 40,
            api_key_pepper="p" * 40,
            db_path=":memory:",
            rate_limit_per_min=3,
            max_body_bytes=4096,
        )
        server = create_http_server(settings)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            create_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/admin/projects",
                method="POST",
                headers={
                    "Authorization": f"Bearer {'a' * 40}",
                    "Content-Type": "application/json",
                },
                data=b'{"slug":"mibicc","name":"mibicc"}',
            )
            with urllib.request.urlopen(create_req, timeout=3) as resp:  # noqa: S310
                token = json.loads(resp.read())["ingest_token"]

            payload = json.dumps(
                {"project_slug": "mibicc", "satisfaction": 5, "no_issues": True, "liked": True}
            ).encode()
            for idx in range(3):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v1/feedback",
                    method="POST",
                    headers={
                        "X-Ingest-Token": token,
                        "X-Client-ID": f"fake-{idx}",
                        "Content-Type": "application/json",
                    },
                    data=payload,
                )
                with urllib.request.urlopen(req, timeout=3) as resp:  # noqa: S310
                    self.assertEqual(resp.status, 201)

            spoofed = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/feedback",
                method="POST",
                headers={
                    "X-Ingest-Token": token,
                    "X-Client-ID": "fake-3",
                    "Content-Type": "application/json",
                },
                data=payload,
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(spoofed, timeout=3)  # noqa: S310
            self.assertEqual(ctx.exception.code, 429)
        finally:
            server.shutdown()
            server.server_close()
