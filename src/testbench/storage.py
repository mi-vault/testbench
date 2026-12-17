from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass

from testbench.config import Settings
from testbench.security import hash_token


class NotFoundError(KeyError):
    """Raised when a requested project, feedback entry, or event does not exist."""


class ConflictError(ValueError):
    """Raised on duplicate project registration, idempotency conflict, or stale optimistic lock."""


_QUOTED_RE = re.compile(r"'[^']*'|\"[^\"]*\"")
_HEX_RE = re.compile(r"0x[0-9a-f]+")
_LONG_ID_RE = re.compile(r"\b[0-9a-f]{8,}-[0-9a-f-]{8,}\b|\b[0-9a-f]{16,}\b")
_NUMERIC_RE = re.compile(r"\b\d+(?:\.\d+)+|\b\d+\b")
_NON_WORD_RE = re.compile(r"[^a-z0-9#]+")


def normalize_for_fingerprint(message: str) -> str:
    """Normalizes an error message so volatile values don't split clusters.

    Numbers, hex addresses, UUID/long IDs, version strings, and quoted
    payloads are replaced with ``#`` before hashing; the remaining words
    identify the *shape* of the error. This keeps "user 123 failed" and
    "user 987 failed" in one cluster.
    """
    text = _QUOTED_RE.sub(" # ", message.lower())
    text = _HEX_RE.sub(" # ", text)
    text = _LONG_ID_RE.sub(" # ", text)
    text = _NUMERIC_RE.sub(" # ", text)
    text = _NON_WORD_RE.sub(" ", text)
    return " ".join(text.split())[:160]


def error_fingerprint(project_slug: str, error_code: str, message: str) -> str:
    """Computes a stable 16-hex-char cluster fingerprint for an error event."""
    normalized = normalize_for_fingerprint(message)
    raw = f"{project_slug}:{error_code}:{normalized}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


@dataclass(frozen=True)
class ProjectSummary:
    """Aggregated testing report metrics and user-acclaim evaluation."""

    project_slug: str
    total_feedback: int
    issue_free_count: int
    issue_free_pct: float
    avg_satisfaction: float
    satisfied_pct: float
    likes_count: int
    like_rate_pct: float
    total_errors: int
    user_acclaimed: bool


class TtlSummaryCache:
    """Thread-safe short-TTL cache reducing read pressure on hot summary queries."""

    def __init__(self, ttl_seconds: float) -> None:
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[float, ProjectSummary]] = {}

    def get(self, key: str) -> ProjectSummary | None:
        """Returns cached summary when unexpired."""
        now = time.monotonic()
        with self._lock:
            item = self._entries.get(key)
            if not item or now >= item[0]:
                self._entries.pop(key, None)
                return None
            return item[1]

    def set(self, key: str, value: ProjectSummary) -> None:
        """Stores summary snapshot for ttl_seconds."""
        with self._lock:
            self._entries[key] = (time.monotonic() + self._ttl, value)

    def invalidate(self, key: str) -> None:
        """Evicts a project cache entry after mutations."""
        with self._lock:
            self._entries.pop(key, None)


class PulseRepository:
    """SQLite-backed relational store mirroring the indexed PostgreSQL schema."""

    def __init__(self, db_path: str, pepper: str, cache_ttl_seconds: float = 5.0) -> None:
        self._pepper = pepper
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self.cache = TtlSummaryCache(cache_ttl_seconds)
        self._init_schema()

    def _init_schema(self) -> None:
        """Creates indexed tables for projects, feedback, errors, outbox, postmortems, and idempotency."""
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS projects (
                    slug TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    ingest_token_hash TEXT NOT NULL,
                    webhook_url TEXT,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS feedback_entries (
                    id TEXT PRIMARY KEY,
                    project_slug TEXT NOT NULL,
                    satisfaction INTEGER NOT NULL,
                    no_issues INTEGER NOT NULL,
                    liked INTEGER NOT NULL,
                    comment TEXT NOT NULL,
                    app_version TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'new',
                    version INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_fb_proj ON feedback_entries(project_slug, created_at DESC);
                CREATE TABLE IF NOT EXISTS error_events (
                    id TEXT PRIMARY KEY,
                    project_slug TEXT NOT NULL,
                    error_code TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    message TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    app_version TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_err_proj_fp ON error_events(project_slug, fingerprint);
                CREATE TABLE IF NOT EXISTS outbox_events (
                    id TEXT PRIMARY KEY,
                    topic TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 3,
                    status TEXT NOT NULL DEFAULT 'pending',
                    next_retry_at REAL NOT NULL,
                    last_error TEXT,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_outbox_due ON outbox_events(status, next_retry_at);
                CREATE TABLE IF NOT EXISTS postmortems (
                    id TEXT PRIMARY KEY,
                    project_slug TEXT NOT NULL,
                    title TEXT NOT NULL,
                    root_cause TEXT NOT NULL,
                    action_items TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS test_runs (
                    id TEXT PRIMARY KEY,
                    project_slug TEXT NOT NULL,
                    suite TEXT NOT NULL,
                    test_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    commit_sha TEXT NOT NULL,
                    ci_url TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_testruns_proj_created ON test_runs(project_slug, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_testruns_proj_status ON test_runs(project_slug, status);
                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    scope_key TEXT PRIMARY KEY,
                    payload_hash TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    response_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
                """
            )

    def create_project(self, slug: str, name: str, webhook_url: str | None = None) -> dict[str, str]:
        """Registers a project and returns its metadata alongside a one-time ingest token."""
        raw_token = f"tb_ing_{secrets.token_urlsafe(24)}"
        token_hash = hash_token(raw_token, self._pepper)
        now = time.time()
        audit_id = f"aud_{secrets.token_hex(6)}"
        with self._lock:
            existing = self._conn.execute("SELECT 1 FROM projects WHERE slug = ?", (slug,)).fetchone()
            if existing:
                raise ConflictError("Project slug already exists")
            with self._conn:
                self._conn.execute(
                    "INSERT INTO projects(slug, name, ingest_token_hash, webhook_url, active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
                    (slug, name, token_hash, webhook_url, now),
                )
                self._conn.execute(
                    "INSERT INTO audit_logs(id, actor, action, target, created_at) VALUES (?, 'admin', 'project.created', ?, ?)",
                    (audit_id, slug, now),
                )
        return {"slug": slug, "name": name, "ingest_token": raw_token}

    def rotate_ingest_token(self, slug: str) -> dict[str, str]:
        """Replaces a project ingest token hash, immediately invalidating the old token."""
        raw_token = f"tb_ing_{secrets.token_urlsafe(24)}"
        token_hash = hash_token(raw_token, self._pepper)
        now = time.time()
        audit_id = f"aud_{secrets.token_hex(6)}"
        with self._lock:
            row = self._conn.execute("SELECT slug FROM projects WHERE slug = ?", (slug,)).fetchone()
            if not row:
                raise NotFoundError("Project not found")
            with self._conn:
                self._conn.execute(
                    "UPDATE projects SET ingest_token_hash = ? WHERE slug = ?",
                    (token_hash, slug),
                )
                self._conn.execute(
                    "INSERT INTO audit_logs(id, actor, action, target, created_at) VALUES (?, 'admin', 'token.rotated', ?, ?)",
                    (audit_id, slug, now),
                )
        return {"slug": slug, "ingest_token": raw_token}

    def get_project(self, slug: str) -> sqlite3.Row:
        """Fetches a registered project row or raises NotFoundError."""
        with self._lock:
            row = self._conn.execute("SELECT * FROM projects WHERE slug = ?", (slug,)).fetchone()
        if not row:
            raise NotFoundError("Project not found")
        return row

    def _project_exists_locked(self, slug: str) -> bool:
        """Checks project existence; caller must hold ``self._lock``."""
        row = self._conn.execute(
            "SELECT 1 FROM projects WHERE slug = ?", (slug,)
        ).fetchone()
        return row is not None

    def _check_idempotency_locked(
        self, scope: str, key: str, payload_hash: str
    ) -> tuple[int, dict[str, object]] | None:
        """Returns an idempotent replay or raises ConflictError; lock must be held."""
        row = self._conn.execute(
            "SELECT payload_hash, status_code, response_json FROM idempotency_keys WHERE scope_key = ?",
            (f"{scope}:{key}",),
        ).fetchone()
        if not row:
            return None
        if row["payload_hash"] != payload_hash:
            raise ConflictError("Idempotency-Key reused with different payload")
        return int(row["status_code"]), json.loads(row["response_json"])

    def _save_idempotency_locked(
        self, scope: str, key: str, payload_hash: str, status: int, body: dict[str, object]
    ) -> None:
        """Persists an idempotency snapshot inside the caller's transaction."""
        self._conn.execute(
            "INSERT INTO idempotency_keys(scope_key, payload_hash, status_code, response_json) VALUES (?, ?, ?, ?)",
            (f"{scope}:{key}", payload_hash, status, json.dumps(body)),
        )

    def check_idempotency(self, scope: str, key: str, payload_hash: str) -> tuple[int, dict[str, object]] | None:
        """Returns cached response for matching Idempotency-Key or raises ConflictError."""
        with self._lock:
            return self._check_idempotency_locked(scope, key, payload_hash)

    def save_idempotency(self, scope: str, key: str, payload_hash: str, status: int, body: dict[str, object]) -> None:
        """Persists idempotent response snapshot for duplicate retry defense."""
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO idempotency_keys(scope_key, payload_hash, status_code, response_json) VALUES (?, ?, ?, ?)",
                (f"{scope}:{key}", payload_hash, status, json.dumps(body)),
            )

    def ping(self) -> bool:
        """Returns True when the database answers a trivial query."""
        try:
            with self._lock:
                self._conn.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False

    def record_feedback(
        self,
        project_slug: str,
        satisfaction: int,
        no_issues: bool,
        liked: bool,
        comment: str,
        app_version: str,
    ) -> dict[str, object]:
        """Inserts feedback and enqueues an outbox notification atomically."""
        result, _ = self.record_feedback_once(
            project_slug, satisfaction, no_issues, liked, comment, app_version
        )
        return result

    def record_feedback_once(
        self,
        project_slug: str,
        satisfaction: int,
        no_issues: bool,
        liked: bool,
        comment: str,
        app_version: str,
        *,
        idempotency_key: str | None = None,
        payload_hash: str | None = None,
    ) -> tuple[dict[str, object], bool]:
        """Atomically inserts feedback unless ``idempotency_key`` already replayed.

        Dedupe check, insert, outbox row, and idempotency snapshot commit in
        one transaction under one lock, so concurrent retries create exactly
        one record. Returns ``(result, replayed)``.
        """
        if idempotency_key and not payload_hash:
            raise ValueError("payload_hash is required with an idempotency key")
        fb_id = f"fb_{secrets.token_hex(8)}"
        now = time.time()
        result: dict[str, object] = {
            "id": fb_id,
            "project_slug": project_slug,
            "status": "new",
            "version": 1,
        }
        payload = json.dumps(
            {
                "id": fb_id,
                "project_slug": project_slug,
                "satisfaction": satisfaction,
                "no_issues": no_issues,
                "liked": liked,
            }
        )
        with self._lock:
            if idempotency_key:
                cached = self._check_idempotency_locked(
                    f"fb:{project_slug}", idempotency_key, payload_hash or ""
                )
                if cached is not None:
                    return cached[1], True
            if not self._project_exists_locked(project_slug):
                raise NotFoundError("Project not found")
            with self._conn:
                self._conn.execute(
                    "INSERT INTO feedback_entries(id, project_slug, satisfaction, no_issues, liked, comment, app_version, status, version, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, 'new', 1, ?)",
                    (fb_id, project_slug, satisfaction, int(no_issues), int(liked), comment, app_version, now),
                )
                self._conn.execute(
                    "INSERT INTO outbox_events(id, topic, payload_json, attempts, max_attempts, status, next_retry_at, created_at) "
                    "VALUES (?, 'feedback.created', ?, 0, 3, 'pending', ?, ?)",
                    (f"evt_{secrets.token_hex(8)}", payload, now, now),
                )
                if idempotency_key:
                    self._save_idempotency_locked(
                        f"fb:{project_slug}", idempotency_key, payload_hash or "", 201, result
                    )
        self.cache.invalidate(project_slug)
        return result, False

    def update_feedback_status(self, feedback_id: str, new_status: str, expected_version: int) -> dict[str, object]:
        """Updates feedback triage status using optimistic locking on version."""
        with self._lock:
            row = self._conn.execute(
                "SELECT id, project_slug, version FROM feedback_entries WHERE id = ?",
                (feedback_id,),
            ).fetchone()
            if not row:
                raise NotFoundError("Feedback entry not found")
            with self._conn:
                cur = self._conn.execute(
                    "UPDATE feedback_entries SET status = ?, version = version + 1 WHERE id = ? AND version = ?",
                    (new_status, feedback_id, expected_version),
                )
                if cur.rowcount == 0:
                    raise ConflictError("Optimistic lock version mismatch")
        self.cache.invalidate(str(row["project_slug"]))
        return {"id": feedback_id, "status": new_status, "version": expected_version + 1}

    def record_error(
        self,
        project_slug: str,
        error_code: str,
        message: str,
        environment: str,
        app_version: str,
        severity: str,
    ) -> dict[str, object]:
        """Ingests sanitized error telemetry and queues critical alerts."""
        result, _ = self.record_error_once(
            project_slug, error_code, message, environment, app_version, severity
        )
        return result

    def record_error_once(
        self,
        project_slug: str,
        error_code: str,
        message: str,
        environment: str,
        app_version: str,
        severity: str,
        *,
        idempotency_key: str | None = None,
        payload_hash: str | None = None,
    ) -> tuple[dict[str, object], bool]:
        """Atomically ingests an error with optional Idempotency-Key dedupe."""
        if idempotency_key and not payload_hash:
            raise ValueError("payload_hash is required with an idempotency key")
        err_id = f"err_{secrets.token_hex(8)}"
        fingerprint = error_fingerprint(project_slug, error_code, message)
        now = time.time()
        result: dict[str, object] = {"id": err_id, "fingerprint": fingerprint, "severity": severity}
        with self._lock:
            if idempotency_key:
                cached = self._check_idempotency_locked(
                    f"err:{project_slug}", idempotency_key, payload_hash or ""
                )
                if cached is not None:
                    return cached[1], True
            if not self._project_exists_locked(project_slug):
                raise NotFoundError("Project not found")
            with self._conn:
                self._conn.execute(
                    "INSERT INTO error_events(id, project_slug, error_code, fingerprint, message, environment, app_version, severity, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (err_id, project_slug, error_code, fingerprint, message, environment, app_version, severity, now),
                )
                if severity in ("high", "critical"):
                    payload = json.dumps(
                        {
                            "id": err_id,
                            "project_slug": project_slug,
                            "error_code": error_code,
                            "fingerprint": fingerprint,
                            "severity": severity,
                        }
                    )
                    self._conn.execute(
                        "INSERT INTO outbox_events(id, topic, payload_json, attempts, max_attempts, status, next_retry_at, created_at) "
                        "VALUES (?, 'error.alert', ?, 0, 3, 'pending', ?, ?)",
                        (f"evt_{secrets.token_hex(8)}", payload, now, now),
                    )
                if idempotency_key:
                    self._save_idempotency_locked(
                        f"err:{project_slug}", idempotency_key, payload_hash or "", 201, result
                    )
        self.cache.invalidate(project_slug)
        return result, False

    def record_test_run(
        self,
        project_slug: str,
        suite: str,
        test_name: str,
        status: str,
        duration_ms: int,
        commit_sha: str,
        ci_url: str,
        message: str,
    ) -> dict[str, object]:
        """Stores one CI/test result; failed/error runs enqueue a test.failed alert."""
        result, _ = self.record_test_run_once(
            project_slug, suite, test_name, status, duration_ms, commit_sha, ci_url, message
        )
        return result

    def record_test_run_once(
        self,
        project_slug: str,
        suite: str,
        test_name: str,
        status: str,
        duration_ms: int,
        commit_sha: str,
        ci_url: str,
        message: str,
        *,
        idempotency_key: str | None = None,
        payload_hash: str | None = None,
    ) -> tuple[dict[str, object], bool]:
        """Atomically stores a test run with optional Idempotency-Key dedupe."""
        if idempotency_key and not payload_hash:
            raise ValueError("payload_hash is required with an idempotency key")
        run_id = f"tr_{secrets.token_hex(8)}"
        now = time.time()
        result: dict[str, object] = {
            "id": run_id,
            "project_slug": project_slug,
            "suite": suite,
            "test_name": test_name,
            "status": status,
        }
        with self._lock:
            if idempotency_key:
                cached = self._check_idempotency_locked(
                    f"tr:{project_slug}", idempotency_key, payload_hash or ""
                )
                if cached is not None:
                    return cached[1], True
            if not self._project_exists_locked(project_slug):
                raise NotFoundError("Project not found")
            with self._conn:
                self._conn.execute(
                    "INSERT INTO test_runs(id, project_slug, suite, test_name, status, duration_ms, commit_sha, ci_url, message, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (run_id, project_slug, suite, test_name, status, duration_ms, commit_sha, ci_url, message, now),
                )
                if status in ("failed", "error"):
                    payload = json.dumps(
                        {
                            "id": run_id,
                            "project_slug": project_slug,
                            "suite": suite,
                            "test_name": test_name,
                            "status": status,
                            "commit_sha": commit_sha,
                        }
                    )
                    self._conn.execute(
                        "INSERT INTO outbox_events(id, topic, payload_json, attempts, max_attempts, status, next_retry_at, created_at) "
                        "VALUES (?, 'test.failed', ?, 0, 3, 'pending', ?, ?)",
                        (f"evt_{secrets.token_hex(8)}", payload, now, now),
                    )
                if idempotency_key:
                    self._save_idempotency_locked(
                        f"tr:{project_slug}", idempotency_key, payload_hash or "", 201, result
                    )
        return result, False

    def get_summary(self, project_slug: str) -> ProjectSummary:
        """Computes indexed single-pass summary metrics with TTL caching."""
        cached = self.cache.get(project_slug)
        if cached:
            return cached
        self.get_project(project_slug)
        with self._lock:
            fb_row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(no_issues), 0) AS issue_free,
                    COALESCE(SUM(liked), 0) AS likes,
                    COALESCE(AVG(satisfaction), 0.0) AS avg_sat,
                    COALESCE(SUM(CASE WHEN satisfaction >= 4 THEN 1 ELSE 0 END), 0) AS satisfied
                FROM feedback_entries
                WHERE project_slug = ?
                """,
                (project_slug,),
            ).fetchone()
            err_row = self._conn.execute(
                "SELECT COUNT(*) AS total FROM error_events WHERE project_slug = ?",
                (project_slug,),
            ).fetchone()

        total = int(fb_row["total"])
        issue_free = int(fb_row["issue_free"])
        likes = int(fb_row["likes"])
        satisfied = int(fb_row["satisfied"])
        avg_sat = round(float(fb_row["avg_sat"]), 2) if total else 0.0
        issue_free_pct = round((issue_free / total) * 100.0, 2) if total else 0.0
        satisfied_pct = round((satisfied / total) * 100.0, 2) if total else 0.0
        like_rate_pct = round((likes / total) * 100.0, 2) if total else 0.0
        acclaimed = total >= 5 and avg_sat >= 4.2 and issue_free_pct >= 80.0

        summary = ProjectSummary(
            project_slug=project_slug,
            total_feedback=total,
            issue_free_count=issue_free,
            issue_free_pct=issue_free_pct,
            avg_satisfaction=avg_sat,
            satisfied_pct=satisfied_pct,
            likes_count=likes,
            like_rate_pct=like_rate_pct,
            total_errors=int(err_row["total"]),
            user_acclaimed=acclaimed,
        )
        self.cache.set(project_slug, summary)
        return summary

    def get_timeseries(self, project_slug: str, days: int = 14) -> dict[str, object]:
        """Returns per-day series (oldest first) for the dashboard charts."""
        self.get_project(project_slug)
        from datetime import UTC, datetime, timedelta

        end_day = datetime.now(UTC).date()
        start_day = end_day - timedelta(days=days - 1)
        start_epoch = datetime(
            start_day.year, start_day.month, start_day.day, tzinfo=UTC
        ).timestamp()
        day_list = [(start_day + timedelta(days=i)).isoformat() for i in range(days)]

        fb_by_day: dict[str, tuple[int, float, float]] = {}
        err_by_day: dict[str, int] = {}
        test_by_day: dict[str, tuple[int, int, int]] = {}
        with self._lock:
            for row in self._conn.execute(
                """
                SELECT date(created_at, 'unixepoch') AS day, COUNT(*) AS n,
                       COALESCE(AVG(satisfaction), 0.0) AS avg_sat,
                       COALESCE(SUM(no_issues), 0) AS issue_free
                FROM feedback_entries
                WHERE project_slug = ? AND created_at >= ?
                GROUP BY day
                """,
                (project_slug, start_epoch),
            ).fetchall():
                fb_by_day[str(row["day"])] = (
                    int(row["n"]),
                    float(row["avg_sat"]),
                    float(row["issue_free"]),
                )
            for row in self._conn.execute(
                """
                SELECT date(created_at, 'unixepoch') AS day, COUNT(*) AS n
                FROM error_events
                WHERE project_slug = ? AND created_at >= ?
                GROUP BY day
                """,
                (project_slug, start_epoch),
            ).fetchall():
                err_by_day[str(row["day"])] = int(row["n"])
            for row in self._conn.execute(
                """
                SELECT date(created_at, 'unixepoch') AS day,
                       SUM(CASE WHEN status = 'passed' THEN 1 ELSE 0 END) AS passed,
                       SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed,
                       SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END) AS errors
                FROM test_runs
                WHERE project_slug = ? AND created_at >= ?
                GROUP BY day
                """,
                (project_slug, start_epoch),
            ).fetchall():
                test_by_day[str(row["day"])] = (
                    int(row["passed"] or 0),
                    int(row["failed"] or 0),
                    int(row["errors"] or 0),
                )

        def series(values: dict) -> list:
            return [values.get(day, 0) for day in day_list]

        fb_counts = series({d: v[0] for d, v in fb_by_day.items()})
        return {
            "project_slug": project_slug,
            "days": day_list,
            "feedback_counts": fb_counts,
            "avg_satisfaction": [
                round(fb_by_day.get(day, (0, 0.0, 0.0))[1], 2) for day in day_list
            ],
            "issue_free_pct": [
                round((fb_by_day.get(day, (0, 0.0, 0.0))[2] / fb_by_day.get(day, (1, 0, 0))[0]) * 100.0, 2)
                if fb_by_day.get(day, (0, 0.0, 0.0))[0]
                else 0.0
                for day in day_list
            ],
            "error_counts": series(err_by_day),
            "test_passed": series({d: v[0] for d, v in test_by_day.items()}),
            "test_failed": series({d: v[1] + v[2] for d, v in test_by_day.items()}),
            "pass_rate_pct": [
                round(
                    (test_by_day.get(day, (0, 0, 0))[0] / max(1, sum(test_by_day.get(day, (0, 0, 0))))) * 100.0,
                    2,
                )
                if sum(test_by_day.get(day, (0, 0, 0)))
                else 0.0
                for day in day_list
            ],
        }

    def get_admin_report(self, project_slug: str) -> dict[str, object]:
        """Builds full admin quality report including top error clusters and recent feedback."""
        summary = self.get_summary(project_slug)
        with self._lock:
            clusters = [
                dict(r)
                for r in self._conn.execute(
                    """
                    SELECT fingerprint, error_code, severity, COUNT(*) AS occurrences
                    FROM error_events
                    WHERE project_slug = ?
                    GROUP BY fingerprint, error_code, severity
                    ORDER BY occurrences DESC
                    LIMIT 20
                    """,
                    (project_slug,),
                ).fetchall()
            ]
            recent_fb = [
                dict(r)
                for r in self._conn.execute(
                    """
                    SELECT id, satisfaction, no_issues, liked, comment, app_version, status, version
                    FROM feedback_entries
                    WHERE project_slug = ?
                    ORDER BY created_at DESC
                    LIMIT 25
                    """,
                    (project_slug,),
                ).fetchall()
            ]
            postmortems = [
                dict(r)
                for r in self._conn.execute(
                    "SELECT id, title, severity, root_cause, action_items FROM postmortems WHERE project_slug = ? ORDER BY created_at DESC LIMIT 10",
                    (project_slug,),
                ).fetchall()
            ]
            test_row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN status = 'passed' THEN 1 ELSE 0 END), 0) AS passed,
                    COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0) AS failed,
                    COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0) AS errors,
                    COALESCE(SUM(CASE WHEN status = 'skipped' THEN 1 ELSE 0 END), 0) AS skipped,
                    COALESCE(AVG(duration_ms), 0.0) AS avg_duration_ms
                FROM test_runs
                WHERE project_slug = ?
                """,
                (project_slug,),
            ).fetchone()
            recent_runs = [
                dict(r)
                for r in self._conn.execute(
                    """
                    SELECT id, suite, test_name, status, duration_ms, commit_sha, ci_url, message
                    FROM test_runs
                    WHERE project_slug = ?
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT 25
                    """,
                    (project_slug,),
                ).fetchall()
            ]

        return {
            "project_slug": summary.project_slug,
            "metrics": {
                "total_feedback": summary.total_feedback,
                "issue_free_count": summary.issue_free_count,
                "issue_free_pct": summary.issue_free_pct,
                "avg_satisfaction": summary.avg_satisfaction,
                "satisfied_pct": summary.satisfied_pct,
                "likes_count": summary.likes_count,
                "like_rate_pct": summary.like_rate_pct,
                "total_errors": summary.total_errors,
                "user_acclaimed": summary.user_acclaimed,
            },
            "error_clusters": clusters,
            "recent_feedback": recent_fb,
            "postmortems": postmortems,
            "test_summary": {
                "total_runs": int(test_row["total"]),
                "passed": int(test_row["passed"]),
                "failed": int(test_row["failed"]),
                "errors": int(test_row["errors"]),
                "skipped": int(test_row["skipped"]),
                "pass_rate_pct": round(
                    (int(test_row["passed"]) / max(1, int(test_row["total"]) - int(test_row["skipped"]))) * 100.0,
                    2,
                )
                if int(test_row["total"]) - int(test_row["skipped"]) > 0
                else 0.0,
                "avg_duration_ms": round(float(test_row["avg_duration_ms"]), 2),
            },
            "recent_test_runs": recent_runs,
        }

    def create_postmortem(
        self,
        project_slug: str,
        title: str,
        root_cause: str,
        action_items: str,
        severity: str,
    ) -> dict[str, object]:
        """Records an incident postmortem linked to a tracked project."""
        self.get_project(project_slug)
        pm_id = f"pm_{secrets.token_hex(6)}"
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO postmortems(id, project_slug, title, root_cause, action_items, severity, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (pm_id, project_slug, title, root_cause, action_items, severity, time.time()),
            )
        return {"id": pm_id, "project_slug": project_slug, "title": title, "severity": severity}

    def fetch_due_outbox(self, now: float) -> list[dict[str, object]]:
        """Fetches pending outbox events whose retry timestamp is due."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM outbox_events WHERE status = 'pending' AND next_retry_at <= ? ORDER BY created_at ASC LIMIT 50",
                (now,),
            ).fetchall()
        return [dict(r) for r in rows]

    def mark_outbox_delivered(self, event_id: str) -> None:
        """Marks an outbox event as delivered."""
        with self._lock, self._conn:
            self._conn.execute("UPDATE outbox_events SET status = 'delivered' WHERE id = ?", (event_id,))

    def mark_outbox_retry(
        self,
        event_id: str,
        attempts: int,
        max_attempts: int,
        next_retry_at: float,
        error_msg: str,
    ) -> None:
        """Advances retry count with backoff or promotes event to dead_letter status."""
        status = "dead_letter" if attempts >= max_attempts else "pending"
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE outbox_events SET attempts = ?, status = ?, next_retry_at = ?, last_error = ? WHERE id = ?",
                (attempts, status, next_retry_at, error_msg, event_id),
            )

    def list_dlq(self) -> list[dict[str, object]]:
        """Lists all dead-lettered events awaiting admin inspection or replay."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, topic, payload_json, attempts, last_error, created_at FROM outbox_events WHERE status = 'dead_letter' ORDER BY created_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def replay_dlq_event(self, event_id: str) -> dict[str, object]:
        """Resets a dead-lettered event to pending for immediate reprocessing."""
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM outbox_events WHERE id = ? AND status = 'dead_letter'",
                (event_id,),
            ).fetchone()
            if not row:
                raise NotFoundError("Dead-letter event not found")
            with self._conn:
                self._conn.execute(
                    "UPDATE outbox_events SET status = 'pending', attempts = 0, next_retry_at = ? WHERE id = ?",
                    (time.time(), event_id),
                )
        return {"id": event_id, "status": "pending"}

    def list_recent_events_for_stream(self, limit: int = 10) -> list[dict[str, object]]:
        """Reads recent outbox payloads to populate admin SSE live status snapshots."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, topic, status, payload_json, created_at FROM outbox_events ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def record_audit(self, actor: str, action: str, target: str) -> None:
        """Appends an immutable security audit log record."""
        audit_id = f"aud_{secrets.token_hex(6)}"
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO audit_logs(id, actor, action, target, created_at) VALUES (?, ?, ?, ?, ?)",
                (audit_id, actor, action, target, time.time()),
            )

    def list_audit_logs(self, limit: int = 50) -> list[dict[str, object]]:
        """Returns recent security audit records for admin review."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, actor, action, target, created_at FROM audit_logs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]


def create_repository(settings: Settings) -> PulseRepository:
    """Selects the storage backend: PostgreSQL via database_url, else SQLite."""
    if settings.database_url:
        from testbench.storage_pg import PostgresPulseRepository

        return PostgresPulseRepository(
            settings.database_url,
            settings.api_key_pepper,
            cache_ttl_seconds=settings.cache_ttl_seconds,
        )
    return PulseRepository(
        settings.db_path,
        settings.api_key_pepper,
        cache_ttl_seconds=settings.cache_ttl_seconds,
    )
