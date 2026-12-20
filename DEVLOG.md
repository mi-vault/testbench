# TestBench Devlog & Lab Notebook

A collection of notes, architectural decisions, "aha!" moments, and tricky
edge cases encountered while building TestBench incrementally, step by step —
the same tracking style as `mibicc`'s devlog. Each numbered section is one
step: what was built, why, what broke, and how it was verified.

Tracking: [README Roadmap](README.md#roadmap) · Pipeline walkthrough:
[HOW_IT_WORKS.md](HOW_IT_WORKS.md)

---

## 1. Fail-Closed Configuration (`config.py`)

Most hobby servers accept any environment and fail open. TestBench does the
opposite: `Settings` refuses to construct when `TESTBENCH_DEBUG=true` in
production, when any of the three secrets (admin token, webhook secret, API
key pepper) is under 32 characters or matches a known placeholder marker
(`changeme`, `replace-with-`, `default`, `secret`, `example`, `test-only`),
or when limits are non-positive. A misconfigured deploy crashes loudly at
startup instead of silently running insecure. (This rule later caught our
own CI: dummy test tokens containing the word "secret" were correctly
rejected — see §9.)

## 2. Storage First (`storage.py`)

Vertical-slice decision: get a runnable, tested core end-to-end before any
frontend or scaling work. SQLite behind one lock is the zero-dependency
local store; `db/schema.sql` mirrors it in PostgreSQL (BigSerial ids,
`REFERENCES projects(slug)`, CHECK constraints) so the production data model
is designed from day one, not retrofitted.

Key schemas decisions made here and never regretted:
- Ingest tokens stored only as HMAC-SHA256 hashes (pepper-keyed), generated
  as `tb_ing_…` with `secrets.token_urlsafe(24)`
- `version` integer on feedback for optimistic locking (§6)
- `outbox_events` table from the start (§7) — alerting was designed as part
  of the data model, not bolted on later

## 3. Feedback Ingest & Idempotency (`app.py` → `/v1/feedback`)

Testers submit `satisfaction` (strict int 1–5), `no_issues`, `liked`,
comment, app version. Strict typing was a deliberate choice after a real
bug class: JSON `"false"` (string) must be a `400`, never truthy-coerced.

**Idempotency-Key:** retry-safe submission. First response is snapshotted in
`idempotency_keys` scoped `fb:{slug}`; a replay returns it with
`X-Idempotent-Replay: true`, and key reuse with a different payload is a
`409` (`ConflictError`). Known limitation carried forward: the
check-then-save here is not yet atomic under concurrent retries (roadmap
backlog).

## 4. Error Telemetry & Clustering (`/v1/errors`)

Errors are sanitized, secret-scrubbed (`scrub_secrets` masks bearer tokens,
`tb_ing_…` keys, `token=/password=` patterns), and fingerprinted as
`sha256("{slug}:{code}:{message[:80]}")[:16]`. Reports group by
`(fingerprint, error_code, severity)` into clusters with occurrence counts.
High/critical severities enqueue an `error.alert` outbox event in the same
transaction. Edge case noted: fingerprints include the raw message prefix,
so the same bug with different variable numbers (user ids, addresses)
currently forms separate clusters — normalization is roadmap backlog (Step 9
era hardening).

## 5. Admin Isolation & Reports (`/v1/admin/*`)

The rule that shapes the whole router: **auth before routing**. Any path
under `/v1/admin/` must pass the Bearer check (constant-time
`hmac.compare_digest`) before a handler is even selected; unauthenticated
calls get `401` and learn nothing about which admin routes exist.

Reports compute single-pass SQL aggregates (issue-free %, avg satisfaction,
like rate, satisfied %) plus the **User-Acclaimed** rule
(`total >= 5 and avg >= 4.2 and issue_free >= 80`). The public summary
exposes only those aggregates — no comments, no error messages. HTML export
escapes every interpolated value (`escape_html`, `quote=True`).

## 6. Triage, Optimistic Locking, Postmortems & Audit

Feedback status moves `new → acknowledged → resolved | wontfix` via
`UPDATE … SET status=?, version=version+1 WHERE id=? AND version=?`. A stale
`expected_version` affects zero rows → `409`. This prevents lost updates when
two maintainers triage simultaneously, without holding locks across requests.

Postmortems (title, root cause, action items, severity) attach incidents to
projects, and every admin mutation appends to `audit_logs`
(`project.created`, `token.rotated`, `feedback.triaged`, …) — the audit
trail was added in the Phase-1 hardening commit after token rotation made
"who rotated what, when" a real question.

## 7. Outbox, Backoff, Circuit Breaker & DLQ (`outbox.py`)

Transactional outbox pattern: the alert row commits with the business
transaction, so a crash cannot lose a notification. `OutboxDispatcher`
delivers HMAC-signed webhooks (`v1=<digest>` over `timestamp.payload`),
retries with exponential backoff (`base * 2^attempts`), and dead-letters at
`max_attempts` for admin inspection/replay (`POST /v1/admin/dlq/{id}/replay`
resets attempts to 0). A circuit breaker (threshold 3, 30s recovery) stops
retry storms against a down downstream.

Known limitation: when the breaker is open, events are rescheduled *with*
attempts incremented, so a long outage can dead-letter events that were
never actually tried. Fix queued in the hardening backlog. Also note: the
dispatcher is currently a library (tested, embeddable) — running it as a
separate worker process is Step 11.

## 8. Hardening Pass (Phase 1 commit)

`e0320f6` ("Phase 1: harden HTTP server, SSRF/CSRF guards, token rotation,
and audit log") added, each with a regression test in `test_hardening.py`:

- **HTTP server:** pre-read body cap (`413` before JSON decode), invalid
  `Content-Length` → `400`, suppressed server banner, 10s socket timeout
- **CSRF guard:** mutations require `Content-Type: application/json`
  (form-encoded POSTs → `415`); non-object JSON → clean `400`, never `500`
- **SSRF guard:** webhook URLs must be HTTPS, no embedded credentials, no
  loopback/localhost/`.local`/`.internal`, no literal private/loopback/
  link-local/multicast IPs (cloud metadata `169.254.169.254` included)
- **Token rotation:** old ingest token dies the moment rotation completes
- **Log redaction:** `RedactingFilter` scrubs secrets from log records

## 9. CI Fix (`f6f600f`)

After a clean repo recreate (see §10 history note), the *original*
`Security and Tests` workflow failed on its static-check step under current
Ruff/Bandit versions, while all tests passed. Fixes were minimal and
behavior-neutral: `E501` added to the Ruff ignore list (long SQL/docstring
lines are intentional here; all other E-rules still apply), `UP035`
(`Mapping` from `collections.abc`), `UP012` (unnecessary `encode("utf-8")`),
`F401` (unused test import), test-only `S106`/`S310` annotations, `B101`
(`assert` in the report renderer → real `TypeError`), and an annotated
env-configurable `0.0.0.0` bind (`S104`/`B104`). Lesson recorded: §1's
fail-closed secret check also rejected the CI smoke-test dummy tokens
because they contained the word "secret" — the guard working as designed.

## 10. Small-Issues Fix (`181f496`)

Three scoped fixes, one test each:

1. **Error idempotency:** `/v1/errors` lacked dedupe entirely — retries
   inflated error counts and split clusters. Now mirrors feedback:
   `err:{slug}` scope, replay header, `409` on payload mismatch.
2. **Summary rate limit:** the public summary endpoint was the only
   unthrottled route; now limited like everything else.
3. **Spoof-proof client identity:** rate-limit keys were derived from a
   client-supplied `X-Client-ID` header (the server only *defaulted* it
   from the peer IP), so rotating fake headers evaded throttling. Both
   transports (stdlib server, FastAPI wrapper) now drop any client-supplied
   `X-Client-ID` and use the socket peer. Trade-off noted: behind a reverse
   proxy all clients share the proxy's bucket until a trusted-proxy option
   lands (roadmap, Step 11).

## 11. Step 9: Test-Run Ingest & Fingerprint Normalization

Goal: let `mibicc`'s `test.sh` and any CI report *test results*, not just
runtime feedback — `POST /v1/test-runs` with per-project ingest token,
mirroring the feedback/errors pattern exactly (rate-limit bucket `tests:`,
strict types, `Idempotency-Key` replay under `tr:{slug}` scope).

Validation decisions: `status` is an allowlist
(`passed|failed|error|skipped`, case-insensitive); `duration_ms` must be a
real int (booleans rejected) in `0..86400000`; `suite`/`test_name` are
length-capped sanitized text; `commit_sha`/`ci_url` optional for local
runs, but a provided `ci_url` must be http(s) and is secret-scrubbed;
failure `message` is secret-scrubbed like error messages.

Storage: new `test_runs` table (SQLite + PostgreSQL mirror with CHECK
constraints). Failed/error runs insert a `test.failed` outbox row in the
same transaction. Admin report gains `test_summary` — pass rate defined as
`passed / (total − skipped)` so skipped tests neither inflate nor deflate
it — plus `recent_test_runs`, rendered as a second escaped table in HTML.

Also folded in from the backlog: **fingerprint normalization**
(`normalize_for_fingerprint` replaces numbers/hex/long-IDs/quoted strings
with `#`). Edge case recorded: fingerprints for pre-existing stored errors
were computed the old way, so historical clusters keep their old hashes —
only new events get normalized ones.

## 12. Step 10a: FastAPI Production Dispatch

The optional FastAPI wrapper (`create_fastapi_app`) had never been exercised
by a test, and it showed: first run returned `422` on every catch-all route.
Root cause: with `from __future__ import annotations`, FastAPI resolves the
`request` parameter's annotation in module globals, where the locally
imported `Request` class does not exist — so `request` was treated as a
required query parameter. Fix: pin the real class into
`dispatch.__annotations__` before registering the route (with a comment
explaining why, so nobody "cleans it up" back into the bug).

Also in this slice: the synchronous service now runs via
`run_in_threadpool` (previously it blocked the ASGI event loop on every
request), an explicit `GET /` route delegates to the same service router
for transport-consistent behaviour, and production keeps `/docs` disabled.
The new tests skip cleanly when the `api` extra is absent, so the
zero-dependency local path (`test.ps1`/`test.sh`) stays green everywhere;
with FastAPI installed they cover routes, guards, and concurrent dispatch.

Split decision: the PostgreSQL repository + Alembic migrations are Step
10b, a separate verified slice — a second storage backend deserves its own
integration-tested step, not a ride-along in this diff. Also fixed in
passing: recent test-run ordering gained a `rowid DESC` tiebreak, since
equal `created_at` ticks (coarse clocks) made "latest first" flaky.

## 15. Step 11b + Merge: Redis Rate Limiting & Outbox Worker

While Step 11a was being built locally, `main` gained `91c6d44`
("Step 11: Redis rate limiting, atomic idempotency, and outbox worker")
from a parallel session. Merged rather than force-pushed over, with one
editorial decision: **one atomic mechanism, not two.** The remote commit's
app-level `AtomicIdempotencyStore` (claim/complete/release around
non-atomic record calls, concurrent duplicates get `409`) is superseded by
Step 11a's storage-level `record_*_once` (dedupe check + insert + snapshot
in one DB transaction; concurrent retries replay with `201`), so the claim
store was dropped during conflict resolution and its dedicated test
removed — the HTTP-level replay/409 behaviour it tested still passes
against the storage-atomic handlers.

Adopted from the remote commit: `RedisRateLimiter` + `create_rate_limiter`
(sorted-set sliding window, selected by `TESTBENCH_REDIS_URL`, in-memory
fallback), the standalone worker (`python -m testbench.worker`,
`run_worker_once`/`run_worker_loop`, SSRF-checked sender resolving each
project's webhook URL), and its tests (fake-Redis limiter + worker
delivery). Bug fixed in passing: the worker called
`validate_safe_webhook_url(url, allow_private=…)` but no such parameter
existed — it is now a real keyword (debug-only escape hatch permitting
http/private targets; credentials still always rejected), and the
worker's URL-open lines carry Ruff `S310` annotations alongside Bandit's
`nosec`.

## 16. Step 12: Dashboard & Charts

Deliberately not the originally-planned React/TypeScript build: the
dashboard is three static files (`index.html`, `app.js`, `styles.css`)
inside the package, served by the service itself at `/dashboard`. Zero
build step, zero CDN, zero new dependencies — charts are inline SVG
generated from numeric series, which also keeps the strict CSP workable
(a dashboard-scoped CSP replaces `default-src 'none'` only for these
whitelisted assets; path traversal like `/dashboard/../config.py` is a
404 by whitelist construction).

Data comes from `GET /v1/admin/stats/timeseries?project=&days=` (admin
Bearer, days validated 1–90). Both backends bucket by UTC date and the
repository zero-fills missing days so the frontend always receives
equal-length arrays; test pass rate excludes skipped runs from the
denominator (same definition as the Step 9 report). The page keeps the
admin token in `localStorage` only — appropriate for a single-operator
local tool; multi-user auth remains a future step.

## 13. Step 10b: PostgreSQL Backend + Alembic Baseline

`storage_pg.PostgresPulseRepository` mirrors the SQLite repository's public
interface method-for-method (the app layer cannot tell which backend it is
talking to), selected by `TESTBENCH_DATABASE_URL` through
`create_repository()` in `storage.py`; the import is lazy so stdlib-only
environments never need psycopg installed.

PostgreSQL-specific adaptations worth recording: boolean columns take real
bools (SQLite used ints), `SUM(boolean)` is invalid SQL so aggregates use
`CASE WHEN`, `INSERT OR REPLACE` becomes `ON CONFLICT … DO UPDATE`,
`created_at` uses `DEFAULT NOW()` instead of passed epochs (outbox
`next_retry_at` stays a double-precision epoch in both schemas), and
`datetime` values are converted back to epoch floats at the row boundary
so admin JSON stays serializable. Connection model: one lock-guarded
autocommit connection with explicit `transaction()` blocks for
multi-statement writes — pooling is a scale-out concern (Step 11), not
this step.

Alembic baseline (`migrations/versions/0001_initial.py`) is a
self-contained snapshot of `db/schema.sql` plus the `idempotency_keys`
table the reference schema was missing; the repository's idempotent
`CREATE TABLE IF NOT EXISTS` bootstrap remains for fresh dev databases.
Verified against a real local PostgreSQL 16 cluster via the gated
integration test in `tests/test_postgres_repo.py`
(`TESTBENCH_TEST_DATABASE_URL`), which skips cleanly without one.

## 14. Step 11a: Atomic Idempotency, Health, Bounded Server, Trusted Proxy

Split decision (like Step 10): 11a is everything verifiable without new
external services; Redis + the worker process are Step 11b.

- **Atomic idempotency:** `record_feedback_once` / `record_error_once` /
  `record_test_run_once` in both backends do dedupe-check → existence-check
  → insert (+ outbox) → idempotency snapshot in a single transaction under
  one lock. The old flow (check, record, save as three separate locked
  calls) could double-record under concurrent retries and lose the snapshot
  if the process died between record and save. Public `record_*` methods
  remain as wrappers so existing callers/tests are untouched.
- **DB-backed `/health`:** `repo.ping()` (`SELECT 1`) gates the response —
  `503 {"status":"degraded"}` when the database is unreachable, still with
  zero config/detail leakage.
- **Bounded server:** `ThreadingHTTPServer` defaults (unbounded threads,
  backlog 5) replaced by a `ThreadPoolExecutor` server
  (`TESTBENCH_MAX_WORKERS`, default 32, validated 1–512) with a 128-deep
  backlog; HTTP/1.1 keep-alive is on, closing only on pre-read rejections
  (unread bodies would desync the connection). Graceful SIGINT/SIGTERM
  shutdown via a shutdown thread.
- **Trusted-proxy identity:** `client_identity()` in `security.py` — socket
  peer by default; first valid `X-Forwarded-For` entry only when
  `TESTBENCH_TRUST_PROXY_HEADERS=true`. Trade-off unchanged from §10: with
  the flag off behind a proxy, all clients share the proxy's bucket.

## 17. Step 13: Free Deployment (Compose + Caddy)

`docker-compose.yml` runs the full production shape on one free host:
Caddy (only published ports 80/443, automatic TLS) → FastAPI app →
PostgreSQL 16 + Redis 7, plus a one-shot Alembic `migrate` service that
app/worker wait on (`service_completed_successfully`), and the outbox
`worker`. App/Postgres/Redis are `expose`d on the internal network only —
no published token-bearing ports — with read-only filesystems,
`cap_drop: ALL`, `no-new-privileges`, healthchecks, and required-from-env
secrets (compose `${VAR:?…}` fails closed before anything starts).

The Dockerfile now installs the `[api,infra]` extras (FastAPI/uvicorn,
psycopg, redis, alembic) instead of `--no-deps`, and copies `alembic.ini`
+ `migrations/` so the container can migrate itself. `backup.sh` dumps
Postgres to timestamped gzips (newest 7 kept). Verified without a Docker
daemon here: compose YAML parsed and topologically checked (required
env vars, no published ports beyond Caddy, migrate gating) — a full
`docker compose up` smoke test is a host-side step (docs/DEPLOYMENT.md).

## 18. Step 14: Load Testing (k6) — Go Gateway Verdict: Not Needed

`loadtest/k6.js` (smoke/steady/spike arrival-rate scenarios, unique
idempotency key per iteration) against a local FastAPI/SQLite instance:
**44,583 requests, 0.00% failed, p95 11.7ms, ~190 req/s** (full numbers in
docs/LOADTEST.md). The ceiling was the single SQLite write lock
(~63 ingest iterations/s), not request handling — so the planned Go
ingest gateway is explicitly not built; PostgreSQL concurrency + replicas
are the lever if traffic ever demands it.

Two harness bugs found and fixed while measuring (kept here so nobody
repeats them): (1) piping uvicorn's stdout without draining it deadlocks
the server once the OS pipe buffer fills — log to a file instead;
(2) `terminate()` on the `uv run` wrapper leaves the uvicorn child holding
the port — kill by listening socket, and use a fresh project slug per run.
An initially-scary 0% summary success rate traced to the script's
hardcoded slug after the runner went random-slug — a test bug, not an app
bug (60/60 burst summaries returned 200 in isolation).

## 19. Step 15a: Explainable Anomaly Detection (`insights.py`)

`GET /v1/admin/insights/anomalies?project=&days=` runs `detect_anomalies`
over the Step 12 timeseries — no ML dependencies, no API keys, no new
services. Rules (calibrated in `tests/test_insights.py`): error spikes via
modified z-score ≥ 6 vs the trailing 14-day median/MAD with a ≥5/day floor
(quiet-project 0→2 noise never alerts); satisfaction drops ≥0.8 points and
pass-rate drops ≥25 points vs trailing median, only on days with feedback/
test activity respectively; first 7 days are baseline-only. Every flag
carries day/metric/value/baseline/z-score/message, and the dashboard shows
them in an amber panel beside the charts (insights failures never block
the charts). Embeddings/LLM digests remain Step 15b, gated on a user-
supplied API key — rules stay the source of truth, models only suggest.

## 20. Step 15b: Optional LLM Digest (`llm.py`)

`GET /v1/admin/insights/digest` returns the 15a summary plus a `digest`
object. `LlmDigestClient` talks to any OpenAI-compatible
`/chat/completions` endpoint (stdlib `urllib` only — zero new
dependencies) with an injectable transport for tests. The prompt is built
exclusively from rule-based facts (series aggregates + anomaly messages);
no raw comments ever leave the server. Behaviour matrix: provider
unconfigured → deterministic rules digest (`source: "rules"`); provider
errors/empty replies → same text with `source: "rules-fallback"`; success
→ `source: "llm"` with the model name. Config is fail-closed like the
rest: setting `TESTBENCH_LLM_BASE_URL` requires key + model, and the URL
is scheme-validated in `Settings` (the one `urlopen` is annotated on that
basis for Ruff S310/Bandit B310). The dashboard shows the digest in its
own panel and never blocks charts when it fails. Embeddings remain
deferred — nothing in the current features needs them.

## 21. Step 16: `mibicc` Integration (test-run reporter)

`mibicc/test.sh` now times each `assert`/`assert_target` case and reports
to TestBench via `mibicc/testbench_report.py` (stdlib, best-effort: every
failure is swallowed and the suite's behavior/exit codes are unchanged).
Failures post immediately (→ `test.failed` outbox alert); passes are
counted locally and flushed as ONE summary record (`N passed (summary)`,
avg duration) — minimal API volume. The commit SHA comes from
`git rev-parse HEAD` (auto) or `TESTBENCH_COMMIT_SHA`.

Verified end-to-end inside WSL (TestBench + `make test` same host):
healthy run → exit 0, report shows `404 passed (summary)` at 100% pass
rate (durations inflated by `/mnt/c` filesystem overhead — harmless);
deliberately broken assert → exit 1 preserved, failed record with
`expected 99, got 42` landed. WSL gotcha recorded: under NAT networking
the Windows host's `127.0.0.1` is unreachable from the VM (gateway IP or
same-host deployment needed).
