# How TestBench Works: From Feedback to Report

If you want to understand what happens between a tester submitting feedback in
`mibicc` (or any future project) and you reading an acclaim report, this
notebook walks through every stage of TestBench in plain terms, tied directly
to the files in `src/testbench/`.

Think of TestBench as an assembly line of five small specialists:

```text
  Tester / project SDK / CI script
       │  HTTPS (in production, via your reverse proxy)
       ▼
  1. server.py     Raw HTTP over a socket: body cap, timeout, real client IP
       │
       ▼
  2. app.py        Routing + auth guards: public ingest vs. protected admin
       │
       ▼
  3. security.py   Validation: rate limits, tokens, sanitizing, secret-scrubbing
       │
       ▼
  4. storage.py    SQLite (local) / PostgreSQL schema (db/schema.sql):
       │           projects, feedback, errors, outbox, postmortems, audit
       ▼
  5. outbox.py     Alert delivery: signed webhooks, backoff retries, DLQ
       │
       ▼
  Admin report (JSON/HTML) · Public summary · Webhook alerts
```

---

## Stage 0: Configuration (`src/testbench/config.py`)

Before any request is served, `Settings.from_env()` builds the configuration
and refuses to start on unsafe values (fail-closed):

- `TESTBENCH_ENV` must be `production`, `staging`, or `development`
- `TESTBENCH_DEBUG` must be `false` in production
- `TESTBENCH_ADMIN_TOKEN`, `TESTBENCH_WEBHOOK_SECRET`, and
  `TESTBENCH_API_KEY_PEPPER` must each be at least 32 characters and not a
  known placeholder (`changeme`, `replace-with-…`, `secret`, …)
- Limits must be positive: `TESTBENCH_RATE_LIMIT_PER_MIN` (default 30),
  `TESTBENCH_MAX_BODY_BYTES` (default 65536), `TESTBENCH_CACHE_TTL_SECONDS`
  (default 5)

Run it with those three secrets unset or weak and the process exits
immediately — there is no insecure default to fall back to.

## Stage 1: HTTP Transport (`src/testbench/server.py`)

`_HardenedHandler` is a standard-library threaded HTTP server with the
dangerous edges filed off:

- **Pre-read body cap:** `Content-Length` is parsed and rejected with `413`
  *before* the body is read, so an oversized upload never reaches the app
- **Timeouts & quiet banners:** 10s socket timeout, empty `Server`/
  `sys_version`, suppressed request logging
- **Authoritative client identity:** any client-supplied `X-Client-ID` header
  is dropped and replaced with the socket peer IP. Rate limiting keys on
  this, so rotating fake headers cannot evade throttling (Step 10/devlog §10).
  `X-Forwarded-For` is honoured only with `TESTBENCH_TRUST_PROXY_HEADERS=true`
  behind your own proxy (Step 11a)
- **Bounded concurrency + keep-alive:** a fixed worker pool
  (`TESTBENCH_MAX_WORKERS`, default 32) behind a 128-deep listen backlog
  replaces unbounded threads; HTTP/1.1 keep-alive stays on, closing only
  when a request was rejected before its body was read (Step 11a)

**Production entrypoint (Step 10a):** the same `TestBenchService` can be
served by FastAPI via `uvicorn testbench.app:create_fastapi_app --factory`.
The stdlib server remains the zero-dependency local/dev path; the FastAPI
app dispatches the synchronous service through `run_in_threadpool` so DB
work never blocks the event loop, keeps docs/OpenAPI disabled in
production, and applies the same authoritative client-identity rule.

## Stage 2: Routing & Auth (`src/testbench/app.py`)

`TestBenchService.handle()` is a small explicit router. The important
structural rule: **admin isolation is checked before routing** — every path
under `/v1/admin/` must pass `_require_admin()` (Bearer token, constant-time
compare) or it never reaches a handler.

| Caller | Proof required | Can do |
| :--- | :--- | :--- |
| Tester / SDK | Per-project `X-Ingest-Token` | Submit feedback & errors for that project only |
| Anyone | Nothing | `GET /health`, public per-project summary (aggregates only) |
| Maintainer | `Authorization: Bearer <admin token>` | Everything under `/v1/admin/*` |

Ingest tokens are never stored raw: creating a project generates
`tb_ing_…`, stores only its HMAC-SHA256 hash (keyed by `api_key_pepper`), and
rotation (`POST /v1/admin/projects/{slug}/rotate-token`) replaces the hash so
the old token dies immediately.

## Stage 3: Validation & Sanitization (`src/testbench/security.py`)

Untrusted input is treated strictly — types are never coerced:

- **Slugs** must match `[a-z0-9][a-z0-9_-]{1,47}` (lowercased first)
- **Text** has control characters stripped and hard length caps
  (comment ≤1000, error message ≤500, …)
- **Strict JSON types:** `satisfaction` must be an `int` in `1..5`;
  `"false"` (string) for a boolean field is a `400`, not truthy
- **Secret scrubbing:** error messages (and feedback comments) are run
  through `scrub_secrets()` so tokens/bearer strings pasted into a crash
  message are stored as `[REDACTED]`, not in plaintext
- **XSS:** everything rendered into the HTML report goes through
  `escape_html()`; security headers (CSP `default-src 'none'`, HSTS,
  `nosniff`, `frame-ancestors 'none'`, …) are sent on every response
- **SSRF guard:** project webhook URLs must be `https://`, carry no embedded
  credentials, and literal private/loopback/link-local IPs are rejected
- **Rate limiting:** a sliding-window limiter (per-minute) with separate
  buckets per route class — `fb:`, `err:`, `tests:`, `summary:`, `admin:` — keyed by
  the authoritative client identity from Stage 1

## Stage 4: Storage (`src/testbench/storage.py`)

One SQLite connection guarded by a `threading.Lock` (the zero-dependency
local runtime; `db/schema.sql` is the PostgreSQL mirror, including the
idempotency table). Tables: `projects`, `feedback_entries`, `error_events`,
`test_runs`, `outbox_events`, `postmortems`, `idempotency_keys`, `audit_logs`
— all indexed by `(project_slug, created_at)`-style composite keys.

Two transactional patterns matter:

1. **Ingest + outbox in one transaction.** Recording feedback inserts the
   feedback row *and* a `feedback.created` outbox row atomically; high/
   critical errors likewise insert an `error.alert` outbox row. The alert can
   never be lost between "recorded" and "notified".
2. **Idempotency-Key replay.** Feedback, errors, and test runs accept an
   `Idempotency-Key`; the first response is snapshotted and replayed
   (`X-Idempotent-Replay: true`) for retries, while reusing a key with a
   different payload is a `409`. Since Step 11a the check, insert, and
   snapshot commit in **one transaction** (`record_*_once` in both
   backends), so concurrent retries cannot double-record.

**Metrics** are computed in single-pass SQL aggregates (no N+1, no loading
rows into Python): totals, issue-free count, likes, satisfied count
(`satisfaction >= 4`), average satisfaction, error count — cached for
`cache_ttl_seconds` and invalidated on every write. The **User-Acclaimed**
badge is `total >= 5 and avg_satisfaction >= 4.2 and issue_free_pct >= 80`.

**Error clustering:** each error gets a fingerprint
`sha256("{slug}:{code}:{normalized}")[:16]`, where normalization replaces
numbers, hex addresses, long IDs, versions, and quoted payloads with `#`
(`normalize_for_fingerprint`) — so the same bug with different user ids
still clusters together. The admin report groups by
`(fingerprint, error_code, severity)` with an occurrence count.

**Test runs (Step 9):** CI scripts report individual results to
`POST /v1/test-runs` (`suite`, `test_name`, `status`
passed/failed/error/skipped, `duration_ms`, optional `commit_sha`/`ci_url`/
`message`). Failed/error runs enqueue a `test.failed` outbox alert in the
same transaction. The admin report aggregates `test_summary` (totals by
status; pass rate excludes skipped from the denominator) and lists recent
runs; the HTML export renders them as a second escaped table.

**Triage concurrency:** feedback carries a `version` column. Updates are
`UPDATE … WHERE id = ? AND version = ?` (optimistic locking) — a stale
version is a `409`, so two maintainers can never silently overwrite each
other's triage decisions.

**PostgreSQL backend (Step 10b):** setting `TESTBENCH_DATABASE_URL` selects
`PostgresPulseRepository` (`src/testbench/storage_pg.py`) via
`create_repository()` — same public interface, psycopg with dict rows,
autocommit plus explicit transactions for multi-statement writes, booleans
and `TIMESTAMPTZ` defaults native to PostgreSQL. Its schema initializes
idempotently on a fresh database; managed deployments use the canonical
Alembic baseline in `migrations/` (`alembic upgrade head`, URL from
`TESTBENCH_DATABASE_URL`) instead. No URL set → SQLite, unchanged.

## Stage 5: Outbox & Alerts (`src/testbench/outbox.py`)

`OutboxDispatcher.process_due()` drains pending outbox rows:

- Each delivery is an HTTPS POST signed `HMAC-SHA256(secret, timestamp.payload)`
  with `X-TestBench-Signature` / `X-TestBench-Timestamp` headers; receivers
  can verify with `verify_webhook()` inside a 300s replay window
- Failures retry with exponential backoff (`base * 2^attempts`), then move
  to the **Dead Letter Queue** (`status = 'dead_letter'`) at `max_attempts`
- A **circuit breaker** (3 failures → open for 30s) protects a down
  downstream from a retry storm; DLQ events can be inspected and replayed
  from the admin API

**Worker process (Step 11b):** `python -m testbench.worker` runs
`run_worker_loop()` in `src/testbench/worker.py` — it polls
`process_due()` on an interval and delivers each event via an
SSRF-checked HTTP sender that resolves the project's `webhook_url` from
the payload (private/loopback targets allowed only in debug mode via
`validate_safe_webhook_url(..., allow_private=...)`). Rate limiting is
likewise distributed when `TESTBENCH_REDIS_URL` is set: `RedisRateLimiter`
in `src/testbench/scale.py` (sorted-set sliding window) replaces the
in-memory limiter through the same `RateLimiter` protocol.

## Dashboard (Step 12)

`GET /dashboard` serves a zero-build static app from
`src/testbench/dashboard/` (whitelisted `index.html`/`app.js`/`styles.css`
only, dashboard-scoped CSP). The page stores the admin token in
`localStorage`, then calls the admin-gated
`GET /v1/admin/stats/timeseries?project=<slug>&days=<1-90>` endpoint and
renders inline SVG charts from the returned series — no framework, no CDN.
Both backends zero-fill missing days (`get_timeseries` in `storage.py` /
`storage_pg.py`, bucketing by UTC date), so charts always have a complete
axis even for quiet projects.

## End-to-End Example

```bash
# 1. Maintainer registers a project (returns a one-time ingest token)
curl -X POST $BASE/v1/admin/projects \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"slug":"mibicc","name":"mibicc"}'

# 2. Tester submits feedback (safe to retry with the same Idempotency-Key)
curl -X POST $BASE/v1/feedback \
  -H "X-Ingest-Token: tb_ing_…" -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: run-42' \
  -d '{"project_slug":"mibicc","satisfaction":5,"no_issues":true,"liked":true,"comment":"clean build"}'

# 3. Anyone can read the public acclaim summary (aggregates only, no comments)
curl $BASE/v1/projects/mibicc/summary

# 4. Maintainer reads the full report and triages
curl $BASE/v1/admin/reports/mibicc -H "Authorization: Bearer $ADMIN_TOKEN"
curl -X PATCH $BASE/v1/admin/feedback/fb_… \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"status":"acknowledged","expected_version":1}'
```

## How to Verify (`tests/`)

```bash
./test.sh        # Linux/macOS
.\test.ps1       # Windows
# equivalent: PYTHONPATH=src python3 -m unittest discover -s tests -v
```

| Test file | Covers |
| :--- | :--- |
| `tests/test_feedback_and_reports.py` | End-to-end workflow, admin isolation, acclaim metrics, idempotent replay (feedback + errors), summary rate limit, XSS-safe HTML, SSE |
| `tests/test_hardening.py` | SSRF/CSRF/type-coercion guards, body limits, token rotation, secret scrubbing, audit log, live HTTP server, spoof-proof rate-limit identity |
| `tests/test_security_and_outbox.py` | Fail-closed config, sanitization/XSS/redaction, webhook HMAC, rate limiter, outbox backoff/DLQ/replay, optimistic locking |
| `tests/test_test_runs.py` | Test-run ingest/idempotency/validation, test-summary aggregates, fingerprint-normalization clustering |
