# TestBench

Open-source central testing, feedback, error telemetry, and report hub for multi-project rollouts (`mibicc`, `foresteye`, and future platforms).

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

TestBench is a dependency-free Python service designed to be clean, secure, and incrementally verifiable: projects send feedback and errors to one hub, and maintainers get acclaim analytics, triage, and alerts from one place.

Detailed decisions, edge cases, and learnings are documented in the [Lab Notebook](DEVLOG.md). For a walkthrough of how a request flows through TestBench, see [How TestBench Works](HOW_IT_WORKS.md), [System Design](docs/SYSTEM_DESIGN.md), and [Deployment](docs/DEPLOYMENT.md).

## Architecture

```
[ Tester / SDK / CI ]
        │
        ▼
   [ server.py ]   (HTTP, body cap, real client IP)
        │
        ▼
   [ app.py ]      (Routing, public vs. admin auth)
        │
        ▼
   [ security.py ] (Rate limits, tokens, sanitizing, scrubbing)
        │
        ▼
   [ storage.py ]  (SQLite local / PostgreSQL schema, metrics, outbox)
        │
        ▼
   [ outbox.py ]   (Signed webhooks, backoff retries, DLQ)
```

## Features

- **Feedback & Error Ingest**: Satisfaction (1–5), `no_issues`, likes, and secret-scrubbed error telemetry — idempotency-key protected on both endpoints.
- **Acclaim Analytics**: Issue-free rate, average satisfaction, like rate, User-Acclaimed badge, and error clusters per project.
- **Dashboard**: Token-gated charts at `/dashboard` — satisfaction, feedback/errors per day, and test pass rate over time.
- **Admin Triage**: Feedback statuses with optimistic locking, postmortems, and an audit log.
- **Reliable Alerts**: Transactional outbox, exponential backoff, circuit breaker, DLQ inspection/replay, HMAC-signed webhooks, standalone worker (`python -m testbench.worker`), optional Redis rate limiting.
- **Security by Default**: Fail-closed config, hashed ingest tokens, XSS escaping, security headers, SSRF guards, log redaction.

## Usage

```bash
# Set the three secrets in .env (see .env.example), then run
PYTHONPATH=src python3 -m testbench.server

# Submit feedback (after creating a project via the admin API)
curl -X POST localhost:8080/v1/feedback \
  -H "X-Ingest-Token: tb_ing_…" -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: run-42' \
  -d '{"project_slug":"mibicc","satisfaction":5,"no_issues":true,"liked":true}'
```

| Access | Method | Path | Purpose |
| :--- | :--- | :--- | :--- |
| Public | `GET` | `/health` | Readiness check (503 when DB is down) |
| Public | `POST` | `/v1/feedback` | Submit feedback |
| Public | `POST` | `/v1/errors` | Submit error telemetry |
| Public | `POST` | `/v1/test-runs` | Report one CI/test result |
| Public | `GET` | `/v1/projects/{slug}/summary` | Public acclaim stats (aggregates only) |
| Admin | `POST` | `/v1/admin/projects` | Register project, issue ingest token |
| Admin | `POST` | `/v1/admin/projects/{slug}/rotate-token` | Rotate ingest token |
| Admin | `GET` | `/v1/admin/reports/{slug}` | Full report (JSON or HTML) |
| Admin | `PATCH` | `/v1/admin/feedback/{id}` | Triage update (`expected_version`) |
| Admin | `POST` | `/v1/admin/postmortems` | Record postmortem |
| Admin | `GET` | `/v1/admin/dlq` | List dead-letter events |
| Admin | `POST` | `/v1/admin/dlq/{id}/replay` | Replay dead-letter event |
| Admin | `GET` | `/v1/admin/audit` | Admin audit log |
| Admin | `GET` | `/v1/admin/stream` | SSE event stream |

## Roadmap

- [x] **Step 1:** Fail-closed config and `/health`
- [x] **Step 2:** Storage, projects, and hashed ingest tokens
- [x] **Step 3:** Feedback ingest with idempotency
- [x] **Step 4:** Error ingest with secret scrubbing and clustering
- [x] **Step 5:** Admin reports and public acclaim summary
- [x] **Step 6:** Triage (optimistic locking), postmortems, audit log
- [x] **Step 7:** Outbox, signed webhooks, backoff, and DLQ
- [x] **Step 8:** Hardening (SSRF/CSRF guards, rate limiting, CI fix, small-issues fix)
- [x] **Step 9:** Test-run ingest (CI results: suite, pass/fail, duration, commit)
- [x] **Step 10a:** FastAPI production dispatch (uvicorn, non-blocking)
- [x] **Step 10b:** PostgreSQL backend + Alembic migrations
- [x] **Step 11a:** Atomic idempotency, DB-backed health, bounded server + keep-alive, trusted-proxy identity
- [x] **Step 11b:** Redis rate limiting + outbox worker process
- [x] **Step 12:** Dashboard and charts (static dashboard + timeseries API)
- [x] **Step 13:** Free deployment (Docker Compose + Caddy, Postgres/Redis, worker, backups)
- [x] **Step 14:** Load testing (k6: 0% failures, p95 ~12ms — Go gateway not needed; see [results](docs/LOADTEST.md))
- [x] **Step 15a:** Explainable anomaly detection (admin insights endpoint + dashboard panel)
- [x] **Step 15b:** Optional LLM digest (OpenAI-compatible, config-gated; deterministic fallback, rules stay source of truth)
- [x] **Step 16:** `mibicc` integration — its test suite reports runs into TestBench (verified end-to-end)

## Deployment

```bash
cp .env.example .env   # fill in your secrets, set your domain in Caddyfile
docker compose up -d --build
```

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — free-tier friendly (Oracle Always Free / homelab), automatic HTTPS via Caddy, Postgres + Redis + worker, `backup.sh` for dumps.

## Building and Testing

Prerequisites: Python 3.11+ (no other dependencies).

```bash
./test.sh        # Linux/macOS
.\test.ps1       # Windows
# equivalent: PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT
