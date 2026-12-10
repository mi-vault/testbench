from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from urllib.parse import parse_qs

from testbench.config import Settings
from testbench.security import (
    SECURITY_HEADERS,
    AuthError,
    InputError,
    RateLimitError,
    SlidingWindowRateLimiter,
    escape_html,
    sanitize_slug,
    sanitize_text,
    verify_admin_bearer,
    verify_hashed_token,
)
from testbench.storage import ConflictError, NotFoundError, PulseRepository

_ALLOWED_FEEDBACK_STATUSES = {"new", "acknowledged", "resolved", "wontfix"}
_ALLOWED_ENVIRONMENTS = {"production", "staging", "development"}
_ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}


class TestBenchService:
    """HTTP router enforcing public form sanitization, strict admin guards, caching, and exports."""

    def __init__(self, settings: Settings, repo: PulseRepository | None = None) -> None:
        self.settings = settings
        self.repo = repo or PulseRepository(
            settings.db_path,
            settings.api_key_pepper,
            cache_ttl_seconds=settings.cache_ttl_seconds,
        )
        self.rate_limiter = SlidingWindowRateLimiter(settings.rate_limit_per_min)

    @staticmethod
    def _header(headers: dict[str, str], target: str) -> str | None:
        """Performs case-insensitive header lookup."""
        low = target.lower()
        for k, v in headers.items():
            if k.lower() == low:
                return v
        return None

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
        """Blocks unauthenticated callers from every /v1/admin/* endpoint."""
        verify_admin_bearer(self._header(headers, "Authorization"), self.settings.admin_token)

    def _handle_feedback_submit(self, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes]:
        """Validates, deduplicates, and records sanitized user testing feedback."""
        client_id = self._header(headers, "X-Client-ID") or "anon"
        self.rate_limiter.check(f"fb:{client_id}")

        data = json.loads(body.decode("utf-8"))
        slug = sanitize_slug(str(data.get("project_slug", "")))
        self._require_ingest_token(headers, slug)

        idem_key = self._header(headers, "Idempotency-Key")
        payload_hash = hashlib.sha256(body).hexdigest()
        if idem_key:
            cached = self.repo.check_idempotency(f"fb:{slug}", idem_key, payload_hash)
            if cached:
                return self._json(cached[0], cached[1], {"X-Idempotent-Replay": "true"})

        raw_sat = data.get("satisfaction")
        if isinstance(raw_sat, bool) or not isinstance(raw_sat, int) or not 1 <= raw_sat <= 5:
            raise InputError("satisfaction must be an integer between 1 and 5")

        no_issues = bool(data.get("no_issues", False))
        liked = bool(data.get("liked", False))
        comment = sanitize_text(str(data.get("comment", "")), max_len=1000, allow_empty=True)
        app_version = sanitize_text(str(data.get("app_version", "0.0.0")), max_len=32)

        res = self.repo.record_feedback(slug, raw_sat, no_issues, liked, comment, app_version)
        if idem_key:
            self.repo.save_idempotency(f"fb:{slug}", idem_key, payload_hash, 201, res)
        return self._json(201, res)

    def _handle_error_ingest(self, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes]:
        """Sanitizes and records application/compiler test error events."""
        client_id = self._header(headers, "X-Client-ID") or "anon"
        self.rate_limiter.check(f"err:{client_id}")

        data = json.loads(body.decode("utf-8"))
        slug = sanitize_slug(str(data.get("project_slug", "")))
        self._require_ingest_token(headers, slug)

        error_code = sanitize_slug(str(data.get("error_code", "")))
        message = sanitize_text(str(data.get("message", "")), max_len=500)
        environment = str(data.get("environment", "production")).strip().lower()
        if environment not in _ALLOWED_ENVIRONMENTS:
            raise InputError("Invalid environment")
        severity = str(data.get("severity", "medium")).strip().lower()
        if severity not in _ALLOWED_SEVERITIES:
            raise InputError("Invalid severity")
        app_version = sanitize_text(str(data.get("app_version", "0.0.0")), max_len=32)

        res = self.repo.record_error(slug, error_code, message, environment, app_version, severity)
        return self._json(201, res)

    @staticmethod
    def _render_html_report(report: dict[str, object]) -> str:
        """Generates an XSS-escaped HTML testing and user-acclaim summary."""
        metrics = report["metrics"]
        assert isinstance(metrics, dict)
        slug = escape_html(str(report["project_slug"]))
        acclaimed_text = "YES" if metrics["user_acclaimed"] else "NO"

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

        return (
            "<!doctype html><html><head><meta charset=\"utf-8\">"
            f"<title>TestBench Report - {slug}</title></head><body>"
            f"<h1>Testing Report: {slug}</h1>"
            f"<p>Total Feedback: {metrics['total_feedback']} | "
            f"Issue-Free: {metrics['issue_free_pct']}% | "
            f"Avg Satisfaction: {metrics['avg_satisfaction']} | "
            f"Liked: {metrics['likes_count']} ({metrics['like_rate_pct']}%) | "
            f"User Acclaimed: {acclaimed_text}</p>"
            f"<table><tbody>{''.join(rows)}</tbody></table>"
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
            if method == "GET" and path == "/health":
                return self._json(200, {"status": "ok", "service": "testbench"})

            if method == "POST" and path == "/v1/feedback":
                return self._handle_feedback_submit(hdrs, body)

            if method == "POST" and path == "/v1/errors":
                return self._handle_error_ingest(hdrs, body)

            if method == "GET" and path.startswith("/v1/projects/") and path.endswith("/summary"):
                slug = sanitize_slug(path[len("/v1/projects/") : -len("/summary")])
                summary = self.repo.get_summary(slug)
                return self._json(200, asdict(summary))

            if path.startswith("/v1/admin/"):
                self._require_admin(hdrs)

                if method == "POST" and path == "/v1/admin/projects":
                    data = json.loads(body.decode("utf-8"))
                    slug = sanitize_slug(str(data.get("slug", "")))
                    name = sanitize_text(str(data.get("name", "")), max_len=100)
                    webhook_url = data.get("webhook_url")
                    if webhook_url is not None:
                        cleaned_url = sanitize_text(str(webhook_url), max_len=300)
                        if not cleaned_url.startswith("https://"):
                            raise InputError("webhook_url must use https://")
                        webhook_url = cleaned_url
                    return self._json(201, self.repo.create_project(slug, name, webhook_url))

                if method == "GET" and path.startswith("/v1/admin/reports/"):
                    slug = sanitize_slug(path[len("/v1/admin/reports/") :])
                    report = self.repo.get_admin_report(slug)
                    if qs.get("format", ["json"])[0].lower() == "html":
                        return self._html(200, self._render_html_report(report))
                    return self._json(200, report)

                if method == "PATCH" and path.startswith("/v1/admin/feedback/"):
                    fb_id = sanitize_text(path[len("/v1/admin/feedback/") :], max_len=40)
                    data = json.loads(body.decode("utf-8"))
                    new_status = str(data.get("status", "")).strip().lower()
                    if new_status not in _ALLOWED_FEEDBACK_STATUSES:
                        raise InputError("Invalid feedback status")
                    expected_ver = data.get("expected_version")
                    if isinstance(expected_ver, bool) or not isinstance(expected_ver, int) or expected_ver < 1:
                        raise InputError("expected_version must be a positive integer")
                    return self._json(200, self.repo.update_feedback_status(fb_id, new_status, expected_ver))

                if method == "POST" and path == "/v1/admin/postmortems":
                    data = json.loads(body.decode("utf-8"))
                    slug = sanitize_slug(str(data.get("project_slug", "")))
                    title = sanitize_text(str(data.get("title", "")), max_len=160)
                    root_cause = sanitize_text(str(data.get("root_cause", "")), max_len=2000)
                    action_items = sanitize_text(str(data.get("action_items", "")), max_len=2000)
                    severity = str(data.get("severity", "high")).strip().lower()
                    if severity not in _ALLOWED_SEVERITIES:
                        raise InputError("Invalid severity")
                    return self._json(
                        201, self.repo.create_postmortem(slug, title, root_cause, action_items, severity)
                    )

                if method == "GET" and path == "/v1/admin/dlq":
                    return self._json(200, {"events": self.repo.list_dlq()})

                if method == "POST" and path.startswith("/v1/admin/dlq/") and path.endswith("/replay"):
                    evt_id = sanitize_text(path[len("/v1/admin/dlq/") : -len("/replay")], max_len=40)
                    return self._json(200, self.repo.replay_dlq_event(evt_id))

                if method == "GET" and path == "/v1/admin/stream":
                    return self._sse(self.repo.list_recent_events_for_stream())

            return self._json(404, {"error": "Not found"})
        except AuthError as exc:
            return self._json(401, {"error": str(exc)})
        except NotFoundError as exc:
            return self._json(404, {"error": str(exc)})
        except ConflictError as exc:
            return self._json(409, {"error": str(exc)})
        except RateLimitError as exc:
            return self._json(429, {"error": str(exc)})
        except (InputError, json.JSONDecodeError, ValueError) as exc:
            return self._json(400, {"error": str(exc)})
        except Exception:
            return self._json(500, {"error": "Internal server error"})


def create_fastapi_app(settings: Settings | None = None):
    """Builds optional FastAPI ASGI application wrapping TestBenchService."""
    from fastapi import FastAPI, Request, Response

    resolved = settings or Settings.from_env()
    svc = TestBenchService(resolved)
    app = FastAPI(
        title="TestBench",
        docs_url=None if resolved.env == "production" else "/docs",
        redoc_url=None,
        openapi_url=None if resolved.env == "production" else "/openapi.json",
        debug=False,
    )

    @app.api_route("/{full_path:path}", methods=["GET", "POST", "PATCH", "DELETE"])
    async def dispatch(request: Request, full_path: str) -> Response:
        raw_path = "/" + full_path.lstrip("/")
        if request.url.query:
            raw_path = f"{raw_path}?{request.url.query}"
        body = await request.body()
        status, hdrs, content = svc.handle(request.method, raw_path, dict(request.headers), body)
        media_type = hdrs.pop("Content-Type", "application/json; charset=utf-8")
        return Response(content=content, status_code=status, headers=hdrs, media_type=media_type)

    return app
