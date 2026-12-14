"""Initial schema (baseline from db/schema.sql, Step 10b).

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-13

Migrations are self-contained snapshots by design: statements are copied
here, not imported from application code, so later code changes never
rewrite history.
"""
from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None

STATEMENTS = ('\n    CREATE TABLE IF NOT EXISTS projects (\n        id BIGSERIAL PRIMARY KEY,\n        slug TEXT NOT NULL UNIQUE,\n        name TEXT NOT NULL,\n        ingest_token_hash TEXT NOT NULL,\n        webhook_url TEXT,\n        active BOOLEAN NOT NULL DEFAULT TRUE,\n        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\n    )\n    ', "\n    CREATE TABLE IF NOT EXISTS feedback_entries (\n        id TEXT PRIMARY KEY,\n        project_slug TEXT NOT NULL REFERENCES projects(slug),\n        satisfaction SMALLINT NOT NULL CHECK (satisfaction BETWEEN 1 AND 5),\n        no_issues BOOLEAN NOT NULL,\n        liked BOOLEAN NOT NULL,\n        comment TEXT NOT NULL,\n        app_version TEXT NOT NULL,\n        status TEXT NOT NULL DEFAULT 'new',\n        version INTEGER NOT NULL DEFAULT 1,\n        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\n    )\n    ", 'CREATE INDEX IF NOT EXISTS idx_feedback_project_created ON feedback_entries(project_slug, created_at DESC)', 'CREATE INDEX IF NOT EXISTS idx_feedback_project_status ON feedback_entries(project_slug, status)', '\n    CREATE TABLE IF NOT EXISTS error_events (\n        id TEXT PRIMARY KEY,\n        project_slug TEXT NOT NULL REFERENCES projects(slug),\n        error_code TEXT NOT NULL,\n        fingerprint TEXT NOT NULL,\n        message TEXT NOT NULL,\n        environment TEXT NOT NULL,\n        app_version TEXT NOT NULL,\n        severity TEXT NOT NULL,\n        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\n    )\n    ', 'CREATE INDEX IF NOT EXISTS idx_errors_project_fingerprint ON error_events(project_slug, fingerprint)', 'CREATE INDEX IF NOT EXISTS idx_errors_project_created ON error_events(project_slug, created_at DESC)', "\n    CREATE TABLE IF NOT EXISTS test_runs (\n        id TEXT PRIMARY KEY,\n        project_slug TEXT NOT NULL REFERENCES projects(slug),\n        suite TEXT NOT NULL,\n        test_name TEXT NOT NULL,\n        status TEXT NOT NULL CHECK (status IN ('passed', 'failed', 'error', 'skipped')),\n        duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),\n        commit_sha TEXT NOT NULL,\n        ci_url TEXT NOT NULL,\n        message TEXT NOT NULL,\n        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\n    )\n    ", 'CREATE INDEX IF NOT EXISTS idx_testruns_project_created ON test_runs(project_slug, created_at DESC)', 'CREATE INDEX IF NOT EXISTS idx_testruns_project_status ON test_runs(project_slug, status)', "\n    CREATE TABLE IF NOT EXISTS outbox_events (\n        id TEXT PRIMARY KEY,\n        topic TEXT NOT NULL,\n        payload_json TEXT NOT NULL,\n        attempts INTEGER NOT NULL DEFAULT 0,\n        max_attempts INTEGER NOT NULL DEFAULT 3,\n        status TEXT NOT NULL DEFAULT 'pending',\n        next_retry_at DOUBLE PRECISION NOT NULL,\n        last_error TEXT,\n        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\n    )\n    ", 'CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox_events(status, next_retry_at)', '\n    CREATE TABLE IF NOT EXISTS postmortems (\n        id TEXT PRIMARY KEY,\n        project_slug TEXT NOT NULL REFERENCES projects(slug),\n        title TEXT NOT NULL,\n        root_cause TEXT NOT NULL,\n        action_items TEXT NOT NULL,\n        severity TEXT NOT NULL,\n        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\n    )\n    ', 'CREATE TABLE IF NOT EXISTS idempotency_keys (scope_key TEXT PRIMARY KEY, payload_hash TEXT NOT NULL, status_code INTEGER NOT NULL, response_json TEXT NOT NULL)', '\n    CREATE TABLE IF NOT EXISTS audit_logs (\n        id TEXT PRIMARY KEY,\n        actor TEXT NOT NULL,\n        action TEXT NOT NULL,\n        target TEXT NOT NULL,\n        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\n    )\n    ', 'CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC)')

_TABLES_DOWNGRADE = (
    "audit_logs",
    "idempotency_keys",
    "postmortems",
    "test_runs",
    "outbox_events",
    "error_events",
    "feedback_entries",
    "projects",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    for table in _TABLES_DOWNGRADE:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
