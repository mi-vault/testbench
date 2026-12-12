# TestBench Roadmap — Step by Step

Vertical slices, `mibicc`-style: each step is small, runnable, and tested
before the next one starts. A step is only checked off when its tests pass
locally **and** the GitHub workflow is green. Decisions and edge cases from
each step land in [../DEVLOG.md](../DEVLOG.md); the pipeline explanation
lives in [HOW_IT_WORKS.md](HOW_IT_WORKS.md).

## Done

- [x] **Step 0 — Docs & tracking scaffold** (`DEVLOG.md`, `HOW_IT_WORKS.md`,
  this roadmap, `test.sh`/`test.ps1` one-command suites)
- [x] **Step 1 — Config & health:** fail-closed settings, `GET /health`
- [x] **Step 2 — Storage & projects:** SQLite schema, project registration,
  hashed ingest tokens, token rotation
- [x] **Step 3 — Feedback ingest:** validation, `Idempotency-Key` replay
- [x] **Step 4 — Error ingest:** secret scrubbing, fingerprint clusters
- [x] **Step 5 — Admin & reports:** Bearer isolation, JSON/HTML reports,
  public acclaim summary, SSE stream
- [x] **Step 6 — Triage & postmortems:** optimistic locking, audit log
- [x] **Step 7 — Outbox & alerts:** signed webhooks, backoff, DLQ + replay,
  circuit breaker (library-level; worker process is Step 11)
- [x] **Step 8 — Hardening (core):** HTTP body limits, SSRF/CSRF guards,
  security headers, secret scrubbing — plus follow-ups: CI static-check fix
  (`f6f600f`) and small-issues fix (`181f496`: error idempotency, summary
  rate limit, spoof-proof client identity)

## Next

- [ ] **Step 9 — Test-run ingest:** projects/CI report test results (suite,
  case, pass/fail, duration, commit, CI link) so `mibicc`'s `test.sh` and
  future projects can report runs, not just runtime feedback. Includes
  fingerprint normalization for error clustering.
- [ ] **Step 10 — Production mode:** FastAPI (non-blocking dispatch) +
  PostgreSQL via `db/schema.sql` + Alembic migrations; SQLite stays the
  zero-dependency local/dev path.
- [ ] **Step 11 — Scale-out basics:** Redis-backed cache/rate-limiting
  (trusted-proxy client identity), separate outbox worker process,
  atomic idempotency (single-transaction check+insert), DB-backed
  `/health`, bounded server concurrency/backlog, keep-alive.
- [ ] **Step 12 — Dashboard & charts:** TypeScript + React + ECharts
  frontend — satisfaction/issue-free trends, error clusters, test pass-rate
  over time; time-series endpoints on the API.
- [ ] **Step 13 — Free deployment:** Docker Compose (app + PostgreSQL +
  Redis + Caddy) on Oracle Cloud Always Free, DuckDNS name, Tailscale-only
  admin access, public ingest paths only, automated backups.
- [ ] **Step 14 — Load-proven scaling (only if measured):** k6 load tests;
  Go ingest gateway in front of the core if sustained traffic demands it.
- [ ] **Step 15 — Intelligence (optional, last):** anomaly detection
  (scikit-learn), embedding-based error clustering (pgvector), LLM report
  digests from a worker — models suggest, rules decide.

## Backlog (small items, fold into the steps above)

- Atomic idempotency for feedback (check+insert in one transaction) → Step 11
- Error fingerprint normalization (strip ids/addresses before hashing) → Step 9
- Circuit-open outbox reschedules must not burn retry attempts → Step 11
- `/health` should ping the database (503 when degraded) → Step 10/11
- Landing page at `GET /` (currently `404`) → Step 12
- Bounded DLQ listing (`LIMIT`) → Step 11
