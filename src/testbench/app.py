from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from testbench.config import Settings
from testbench.insights import summarize as summarize_insights
from testbench.llm import LlmDigestClient
from testbench.scale import RateLimiter, create_rate_limiter
from testbench.security import (
    SECURITY_HEADERS,
    AuthError,
    InputError,
    PayloadTooLargeError,
    RateLimitError,
    UnsupportedMediaError,
    client_identity,
    escape_html,
    sanitize_slug,
    sanitize_text,
    scrub_secrets,
    validate_safe_webhook_url,
    verify_admin_bearer,
    verify_hashed_token,
)
from testbench.storage import ConflictError, NotFoundError, PulseRepository, create_repository

_ALLOWED_FEEDBACK_STATUSES = {"new", "acknowledged", "resolved", "wontfix"}
_ALLOWED_ENVIRONMENTS = {"production", "staging", "development"}
_ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}
_ALLOWED_TEST_STATUSES = {"passed", "failed", "error", "skipped"}

_DASHBOARD_ASSETS = {
    "index.html": "text/html; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "styles.css": "text/css; charset=utf-8",
}
_DASHBOARD_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'"
)


class TestBenchService:
    """HTTP router enforcing public form sanitization, strict admin guards, caching, and exports."""

    def __init__(
        self,
        settings: Settings,
        repo: PulseRepository | None = None,
        rate_limiter: RateLimiter | None = None,
    ) -> None:
        self.settings = settings
        self.repo = repo or create_repository(settings)
        self.rate_limiter = rate_limiter or create_rate_limiter(settings)

    @staticmethod
    def _header(headers: dict[str, str], target: str) -> str | None:
        """Performs case-insensitive header lookup."""
        low = target.lower()
        for k, v in headers.items():
            if k.lower() == low:
                return v
        return None

    @staticmethod
    def _serve_dashboard_asset(name: str) -> tuple[int, dict[str, str], bytes]:
        """Serves a whitelisted dashboard asset with a dashboard-scoped CSP."""
        content_type = _DASHBOARD_ASSETS.get(name)
        if content_type is None:
            return TestBenchService._json(404, {"error": "Not found"})
        asset_path = Path(__file__).parent / "dashboard" / name
        try:
            body = asset_path.read_bytes()
        except OSError:
            return TestBenchService._json(404, {"error": "Not found"})
        hdrs = dict(SECURITY_HEADERS)
        hdrs["Content-Type"] = content_type
        hdrs["Content-Security-Policy"] = _DASHBOARD_CSP
        return 200, hdrs, body

    @staticmethod
    def _json(status: int, payload: object, extra: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
        """Serializes JSON body with full security headers."""
        hdrs = dict(SECURITY_HEADERS)
        hdrs["Content-Type"] = "application/json; charset=utf-8"
        if extra:
            hdrs.update(extra)
        return status, hdrs, json.dumps(payload).encode("utf-8")

    @staticmethod
    def _html(status: int, html_text: str) -> tuple[int, dict[str, str], bytes]:
        """Returns XSS-hardened HTML report response."""
        hdrs = dict(SECURITY_HEADERS)
        hdrs["Content-Type"] = "text/html; charset=utf-8"
        return status, hdrs, html_text.encode("utf-8")

    @staticmethod
    def _sse(events: list[dict[str, object]]) -> tuple[int, dict[str, str], bytes]:
        """Formats recent telemetry events as a Server-Sent Events stream frame batch."""
        hdrs = dict(SECURITY_HEADERS)
        hdrs["Content-Type"] = "text/event-stream; charset=utf-8"
        frames = [f"id: {evt['id']}\nevent: {evt['topic']}\ndata: {json.dumps(evt)}\n\n" for evt in events]
        return 200, hdrs, "".join(frames).encode("utf-8")

    def _require_ingest_token(self, headers: dict[str, str], project_slug: str) -> None:
        """Verifies per-project ingest token in constant time against hashed DB record."""
        project = self.repo.get_project(project_slug)
        if not int(project["active"]):
            raise AuthError("Project ingestion is disabled")
        token = self._header(headers, "X-Ingest-Token")
        if not verify_hashed_token(token, str(project["ingest_token_hash"]), self.settings.api_key_pepper):
            raise AuthError("Invalid or missing ingest token")

    def _require_admin(self, headers: dict[str, str]) -> None:
        """Throttles and authenticates callers for every /v1/admin/* endpoint."""
        client_id = self._header(headers, "X-Client-ID") or "admin"
        self.rate_limiter.check(f"admin:{client_id}")
        verify_admin_bearer(self._header(headers, "Authorization"), self.settings.admin_token)

    def _parse_json_object(self, headers: dict[str, str], body: bytes) -> dict[str, object]:
        """Enforces size limit, JSON content type when specified, and top-level object structure."""
        if len(body) > self.settings.max_body_bytes:
            raise PayloadTooLargeError("Request body exceeds maximum size")
        ctype = self._header(headers, "Content-Type")
        if ctype is not None and not ctype.split(";", 1)[0].strip().lower() == "application/json":
            raise UnsupportedMediaError("Content-Type must be application/json")
        try:
            parsed = json.loads(body.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise InputError("Request body must be valid UTF-8 JSON") from exc
        if not isinstance(parsed, dict):
            raise InputError("JSON body must be an object")
        return parsed

    @staticmethod
    def _opt_str(data: dict[str, object], key: str, default: str = "") -> str:
        """Reads a strict string field without coercing non-string JSON types."""
        val = data.get(key, default)
        if not isinstance(val, str):
            raise InputError(f"{key} must be a string")
        return val

    @staticmethod
    def _opt_bool(data: dict[str, object], key: str, default: bool = False) -> bool:
        """Reads a strict boolean field without truthy string coercion."""
        val = data.get(key, default)
        if not isinstance(val, bool):
            raise InputError(f"{key} must be a boolean")
        return val

    def _handle_feedback_submit(self, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes]:
        """Validates, deduplicates, and records sanitized user testing feedback."""
        client_id = self._header(headers, "X-Client-ID") or "anon"
        self.rate_limiter.check(f"fb:{client_id}")

        data = self._parse_json_object(headers, body)
        slug = sanitize_slug(self._opt_str(data, "project_slug"))
        self._require_ingest_token(headers, slug)

        idem_key = self._header(headers, "Idempotency-Key")
        payload_hash = hashlib.sha256(body).hexdigest() if idem_key else None

        raw_sat = data.get("satisfaction")
        if isinstance(raw_sat, bool) or not isinstance(raw_sat, int) or not 1 <= raw_sat <= 5:
            raise InputError("satisfaction must be an integer between 1 and 5")

        no_issues = self._opt_bool(data, "no_issues", False)
        liked = self._opt_bool(data, "liked", False)
        comment = sanitize_text(self._opt_str(data, "comment", ""), max_len=1000, allow_empty=True)
        app_version = sanitize_text(self._opt_str(data, "app_version", "0.0.0"), max_len=32)

        res, replayed = self.repo.record_feedback_once(
            slug, raw_sat, no_issues, liked, comment, app_version,
            idempotency_key=idem_key, payload_hash=payload_hash,
        )
        if replayed:
            return self._json(201, res, {"X-Idempotent-Replay": "true"})
        return self._json(201, res)

    def _handle_error_ingest(self, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes]:
        """Sanitizes, scrubs secrets from, and records application error events."""
        client_id = self._header(headers, "X-Client-ID") or "anon"
        self.rate_limiter.check(f"err:{client_id}")

        data = self._parse_json_object(headers, body)
        slug = sanitize_slug(self._opt_str(data, "project_slug"))
        self._require_ingest_token(headers, slug)

        idem_key = self._header(headers, "Idempotency-Key")
        payload_hash = hashlib.sha256(body).hexdigest() if idem_key else None

        error_code = sanitize_slug(self._opt_str(data, "error_code"))
        raw_message = sanitize_text(self._opt_str(data, "message"), max_len=500)
        message = scrub_secrets(raw_message)
        environment = self._opt_str(data, "environment", "production").strip().lower()
        if environment not in _ALLOWED_ENVIRONMENTS:
            raise InputError("Invalid environment")
        severity = self._opt_str(data, "severity", "medium").strip().lower()
        if severity not in _ALLOWED_SEVERITIES:
            raise InputError("Invalid severity")
        app_version = sanitize_text(self._opt_str(data, "app_version", "0.0.0"), max_len=32)

        res, replayed = self.repo.record_error_once(
            slug, error_code, message, environment, app_version, severity,
            idempotency_key=idem_key, payload_hash=payload_hash,
        )
        if replayed:
            return self._json(201, res, {"X-Idempotent-Replay": "true"})
        return self._json(201, res)

    def _handle_test_run_submit(self, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes]:
        """Validates and records one CI/test result; failures alert via outbox."""
        client_id = self._header(headers, "X-Client-ID") or "anon"
        self.rate_limiter.check(f"tests:{client_id}")

        data = self._parse_json_object(headers, body)
        slug = sanitize_slug(self._opt_str(data, "project_slug"))
        self._require_ingest_token(headers, slug)

        idem_key = self._header(headers, "Idempotency-Key")
        payload_hash = hashlib.sha256(body).hexdigest() if idem_key else None

        suite = sanitize_text(self._opt_str(data, "suite"), max_len=100)
        test_name = sanitize_text(self._opt_str(data, "test_name"), max_len=300)
        status = self._opt_str(data, "status").strip().lower()
        if status not in _ALLOWED_TEST_STATUSES:
            raise InputError("status must be one of passed, failed, error, skipped")

        raw_duration = data.get("duration_ms")
        if (
            isinstance(raw_duration, bool)
            or not isinstance(raw_duration, int)
            or not 0 <= raw_duration <= 86_400_000
        ):
            raise InputError("duration_ms must be an integer between 0 and 86400000")

        commit_sha = sanitize_text(
            self._opt_str(data, "commit_sha", ""), max_len=64, allow_empty=True
        )
        ci_url = sanitize_text(
            self._opt_str(data, "ci_url", ""), max_len=500, allow_empty=True
        )
        if ci_url:
            parsed = urlparse(ci_url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise InputError("ci_url must be a valid http(s) URL")
            ci_url = scrub_secrets(ci_url)
        message = scrub_secrets(
            sanitize_text(self._opt_str(data, "message", ""), max_len=2000, allow_empty=True)
        )

        res, replayed = self.repo.record_test_run_once(
            slug, suite, test_name, status, raw_duration, commit_sha, ci_url, message,
            idempotency_key=idem_key, payload_hash=payload_hash,
        )
        if replayed:
            return self._json(201, res, {"X-Idempotent-Replay": "true"})
        return self._json(201, res)

    @staticmethod
    def _render_html_report(report: dict[str, object]) -> str:
        """Generates an XSS-escaped HTML testing and user-acclaim summary."""
        metrics = report["metrics"]
        if not isinstance(metrics, dict):
            raise TypeError("report metrics must be a dict")
        slug = escape_html(str(report["project_slug"]))
        acclaimed_text = "YES" if metrics["user_acclaimed"] else "NO"
        test_summary = report.get("test_summary")
        if not isinstance(test_summary, dict):
            test_summary = {}

        rows = []
        for fb in report["recent_feedback"]:  # type: ignore[attr-defined]
            rows.append(
                "<tr>"
                f"<td>{escape_html(str(fb['id']))}</td>"
                f"<td>{fb['satisfaction']}</td>"
                f"<td>{escape_html(str(fb['status']))}</td>"
                f"<td>{escape_html(str(fb['app_version']))}</td>"
                f"<td>{escape_html(str(fb['comment']))}</td>"
                "</tr>"
            )

        test_rows = []
        for run in report.get("recent_test_runs") or []:  # type: ignore[attr-defined]
            test_rows.append(
                "<tr>"
                f"<td>{escape_html(str(run['suite']))}</td>"
                f"<td>{escape_html(str(run['test_name']))}</td>"
                f"<td>{escape_html(str(run['status']))}</td>"
                f"<td>{escape_html(str(run['duration_ms']))}</td>"
                f"<td>{escape_html(str(run['commit_sha']))}</td>"
                "</tr>"
            )

        return (
            "<!doctype html><html><head><meta charset=\"utf-8\">"
            f"<title>TestBench Report - {slug}</title></head><body>"
            f"<h1>Testing Report: {slug}</h1>"
            f"<p>Total Feedback: {metrics['total_feedback']} | "
            f"Issue-Free: {metrics['issue_free_pct']}% | "
            f"Avg Satisfaction: {metrics['avg_satisfaction']} | "
            f"Liked: {metrics['likes_count']} ({metrics['like_rate_pct']}%) | "
            f"User Acclaimed: {acclaimed_text} | "
            f"Tests: {test_summary.get('passed', 0)}/{test_summary.get('total_runs', 0)} passed "
            f"({test_summary.get('pass_rate_pct', 0.0)}%)</p>"
            f"<table><tbody>{''.join(rows)}</tbody></table>"
            f"<h2>Recent Test Runs</h2>"
            f"<table><tbody>{''.join(test_rows)}</tbody></table>"
            "</body></html>"
        )

    def handle(
        self,
        method: str,
        raw_path: str,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        """Dispatches HTTP requests across isolated public and admin routes."""
        hdrs = headers or {}
        path, _, query = raw_path.partition("?")
        qs = parse_qs(query)

        try:
            if method == "GET" and path in ("/dashboard", "/dashboard/"):
                return self._serve_dashboard_asset("index.html")

            if method == "GET" and path.startswith("/dashboard/"):
                return self._serve_dashboard_asset(path[len("/dashboard/") :])

            if method == "GET" and path == "/health":
                if not self.repo.ping():
                    return self._json(503, {"status": "degraded", "service": "testbench"})
                return self._json(200, {"status": "ok", "service": "testbench"})

            if method == "POST" and path == "/v1/feedback":
                return self._handle_feedback_submit(hdrs, body)

            if method == "POST" and path == "/v1/errors":
                return self._handle_error_ingest(hdrs, body)

            if method == "POST" and path == "/v1/test-runs":
                return self._handle_test_run_submit(hdrs, body)

            if method == "GET" and path.startswith("/v1/projects/") and path.endswith("/summary"):
                self.rate_limiter.check(
                    f"summary:{self._header(hdrs, 'X-Client-ID') or 'anon'}"
                )
                slug = sanitize_slug(path[len("/v1/projects/") : -len("/summary")])
                summary = self.repo.get_summary(slug)
                return self._json(200, asdict(summary))

            if path.startswith("/v1/admin/"):
                self._require_admin(hdrs)

                if method == "POST" and path == "/v1/admin/projects":
                    data = self._parse_json_object(hdrs, body)
                    slug = sanitize_slug(self._opt_str(data, "slug"))
                    name = sanitize_text(self._opt_str(data, "name"), max_len=100)
                    raw_webhook = data.get("webhook_url")
                    webhook_url: str | None = None
                    if raw_webhook is not None:
                        if not isinstance(raw_webhook, str):
                            raise InputError("webhook_url must be a string")
                        webhook_url = validate_safe_webhook_url(raw_webhook)
                    return self._json(201, self.repo.create_project(slug, name, webhook_url))

                if method == "POST" and path.startswith("/v1/admin/projects/") and path.endswith("/rotate-token"):
                    slug = sanitize_slug(path[len("/v1/admin/projects/") : -len("/rotate-token")])
                    return self._json(200, self.repo.rotate_ingest_token(slug))

                if method == "GET" and path == "/v1/admin/stats/timeseries":
                    project = qs.get("project", [""])[0].strip()
                    if not project:
                        raise InputError("project query parameter is required")
                    ts_slug = sanitize_slug(project)
                    try:
                        ts_days = int(qs.get("days", ["14"])[0])
                    except ValueError as exc:
                        raise InputError("days must be an integer") from exc
                    if not 1 <= ts_days <= 90:
                        raise InputError("days must be between 1 and 90")
                    return self._json(200, self.repo.get_timeseries(ts_slug, ts_days))

                if method == "GET" and path == "/v1/admin/insights/anomalies":
                    project = qs.get("project", [""])[0].strip()
                    if not project:
                        raise InputError("project query parameter is required")
                    ins_slug = sanitize_slug(project)
                    try:
                        ins_days = int(qs.get("days", ["14"])[0])
                    except ValueError as exc:
                        raise InputError("days must be an integer") from exc
                    if not 1 <= ins_days <= 90:
                        raise InputError("days must be between 1 and 90")
                    series = self.repo.get_timeseries(ins_slug, ins_days)
                    return self._json(200, summarize_insights(series))

                if method == "GET" and path == "/v1/admin/insights/digest":
                    project = qs.get("project", [""])[0].strip()
                    if not project:
                        raise InputError("project query parameter is required")
                    dig_slug = sanitize_slug(project)
                    try:
                        dig_days = int(qs.get("days", ["14"])[0])
                    except ValueError as exc:
                        raise InputError("days must be an integer") from exc
                    if not 1 <= dig_days <= 90:
                        raise InputError("days must be between 1 and 90")
                    series = self.repo.get_timeseries(dig_slug, dig_days)
                    summary = summarize_insights(series)
                    digest = LlmDigestClient(self.settings).digest(series, summary)
                    return self._json(200, {**summary, "digest": digest})

                if method == "GET" and path.startswith("/v1/admin/reports/"):
                    slug = sanitize_slug(path[len("/v1/admin/reports/") :])
                    report = self.repo.get_admin_report(slug)
                    if qs.get("format", ["json"])[0].lower() == "html":
                        return self._html(200, self._render_html_report(report))
                    return self._json(200, report)

                if method == "PATCH" and path.startswith("/v1/admin/feedback/"):
                    fb_id = sanitize_text(path[len("/v1/admin/feedback/") :], max_len=40)
                    data = self._parse_json_object(hdrs, body)
                    new_status = self._opt_str(data, "status").strip().lower()
                    if new_status not in _ALLOWED_FEEDBACK_STATUSES:
                        raise InputError("Invalid feedback status")
                    expected_ver = data.get("expected_version")
                    if isinstance(expected_ver, bool) or not isinstance(expected_ver, int) or expected_ver < 1:
                        raise InputError("expected_version must be a positive integer")
                    out = self.repo.update_feedback_status(fb_id, new_status, expected_ver)
                    self.repo.record_audit("admin", "feedback.triaged", f"{fb_id}:{new_status}")
                    return self._json(200, out)

                if method == "POST" and path == "/v1/admin/postmortems":
                    data = self._parse_json_object(hdrs, body)
                    slug = sanitize_slug(self._opt_str(data, "project_slug"))
                    title = sanitize_text(self._opt_str(data, "title"), max_len=160)
                    root_cause = sanitize_text(self._opt_str(data, "root_cause"), max_len=2000)
                    action_items = sanitize_text(self._opt_str(data, "action_items"), max_len=2000)
                    severity = self._opt_str(data, "severity", "high").strip().lower()
                    if severity not in _ALLOWED_SEVERITIES:
                        raise InputError("Invalid severity")
                    pm = self.repo.create_postmortem(slug, title, root_cause, action_items, severity)
                    self.repo.record_audit("admin", "postmortem.created", str(pm["id"]))
                    return self._json(201, pm)

                if method == "GET" and path == "/v1/admin/dlq":
                    return self._json(200, {"events": self.repo.list_dlq()})

                if method == "POST" and path.startswith("/v1/admin/dlq/") and path.endswith("/replay"):
                    evt_id = sanitize_text(path[len("/v1/admin/dlq/") : -len("/replay")], max_len=40)
                    out = self.repo.replay_dlq_event(evt_id)
                    self.repo.record_audit("admin", "dlq.replayed", evt_id)
                    return self._json(200, out)

                if method == "GET" and path == "/v1/admin/audit":
                    return self._json(200, {"entries": self.repo.list_audit_logs()})

                if method == "GET" and path == "/v1/admin/stream":
                    return self._sse(self.repo.list_recent_events_for_stream())

            return self._json(404, {"error": "Not found"})
        except AuthError as exc:
            return self._json(401, {"error": str(exc)})
        except NotFoundError as exc:
            return self._json(404, {"error": str(exc)})
        except ConflictError as exc:
            return self._json(409, {"error": str(exc)})
        except PayloadTooLargeError as exc:
            return self._json(413, {"error": str(exc)})
        except UnsupportedMediaError as exc:
            return self._json(415, {"error": str(exc)})
        except RateLimitError as exc:
            return self._json(429, {"error": str(exc)})
        except (InputError, json.JSONDecodeError, ValueError) as exc:
            return self._json(400, {"error": str(exc)})
        except Exception:
            return self._json(500, {"error": "Internal server error"})


def create_fastapi_app(settings: Settings | None = None):
    """Builds the production FastAPI application wrapping TestBenchService.

    Run with: ``uvicorn testbench.app:create_fastapi_app --factory``
    The synchronous service (sqlite3) is dispatched via ``run_in_threadpool``
    so requests never block the ASGI event loop.
    """
    from fastapi import FastAPI, Request, Response
    from starlette.concurrency import run_in_threadpool

    resolved = settings or Settings.from_env()
    svc = TestBenchService(resolved)
    app = FastAPI(
        title="TestBench",
        docs_url=None if resolved.env == "production" else "/docs",
        redoc_url=None,
        openapi_url=None if resolved.env == "production" else "/openapi.json",
        debug=False,
    )

    @app.get("/")
    async def root() -> Response:
        status, hdrs, content = await run_in_threadpool(svc.handle, "GET", "/", {}, b"")
        media_type = hdrs.pop("Content-Type", "application/json; charset=utf-8")
        return Response(content=content, status_code=status, headers=hdrs, media_type=media_type)

    async def dispatch(full_path: str, request: Request) -> Response:
        raw_path = "/" + full_path.lstrip("/")
        if request.url.query:
            raw_path = f"{raw_path}?{request.url.query}"
        body = await request.body()
        req_hdrs = {k: v for k, v in request.headers.items() if k.lower() != "x-client-id"}
        req_hdrs["X-Client-ID"] = client_identity(
            req_hdrs,
            request.client.host if request.client else "unknown",
            trust_proxy_headers=resolved.trust_proxy_headers,
        )
        # Synchronous service: keep DB work off the event loop.
        status, hdrs, content = await run_in_threadpool(
            svc.handle, request.method, raw_path, req_hdrs, body
        )
        media_type = hdrs.pop("Content-Type", "application/json; charset=utf-8")
        return Response(content=content, status_code=status, headers=hdrs, media_type=media_type)

    # With `from __future__ import annotations`, FastAPI cannot resolve the
    # locally imported Request type and treats it as a query param (422).
    # Pin the real class before registering the route.
    dispatch.__annotations__["request"] = Request
    app.api_route("/{full_path:path}", methods=["GET", "POST", "PATCH", "DELETE"])(dispatch)

    return app
