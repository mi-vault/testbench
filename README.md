# TestBench

Open-source central testing, feedback, error telemetry, and user-acclaim analytics hub built for multi-project rollouts (`mibicc`, `foresteye`, and future platforms).

## Key Capabilities

- **Public Testing & Feedback Board:** Collects sanitized user feedback, satisfaction scores (`1..5`), `no_issues_found` confirmations, feature likes, and sanitized runtime error telemetry with `Idempotency-Key` protection.
- **Protected Admin Reports & Analytics:** Computes per-project **Issue-Free Rate**, **Average Satisfaction**, **Like Rate**, **User-Acclaimed** badge status, error clusters, XSS-safe HTML/JSON report exports, and postmortem tracking.
- **Built for Open-Source Security:** Fail-closed env validation (`DEBUG=false` in production), strict route isolation (`401`/`403` on all `/v1/admin/*` endpoints), HMAC-hashed ingest tokens, XSS escaping, full security headers, sliding-window rate limiting, and log redaction.
- **Reliable Event & Alert Pipeline:** Transactional outbox, exponential backoff retries, Dead Letter Queue (DLQ) inspection/replay, optimistic concurrency locking (`version`), and HMAC-SHA256 signed webhook alerts (compatible with QStash / WhatsApp template dispatchers).

## Documentation

- [How TestBench Works](docs/HOW_IT_WORKS.md)
- [Devlog & Lab Notebook](DEVLOG.md)
- [Roadmap (step by step)](docs/ROADMAP.md)
- [System Design & Distributed Patterns](docs/SYSTEM_DESIGN.md)
- [PostgreSQL Schema](db/schema.sql)
- [Security Policy](SECURITY.md)

## Quickstart

Run the full unit, security, outbox/DLQ, and HTTP suite with Python 3.11+:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

One-command equivalents: `./test.sh` (Linux/macOS) · `.\test.ps1` (Windows).

### Route Surface

| Access | Method | Path | Purpose |
| :--- | :--- | :--- | :--- |
| Public | `GET` | `/health` | Minimal readiness check (never leaks config or secrets) |
| Public | `POST` | `/v1/feedback` | Submit sanitized feedback (`satisfaction`, `no_issues`, `liked`) |
| Public | `POST` | `/v1/errors` | Ingest error telemetry (sanitized, secret-scrubbed, size-capped) |
| Public | `GET` | `/v1/projects/{slug}/summary` | Aggregated public acclaim stats only (zero PII or error traces) |
| Admin | `POST` | `/v1/admin/projects` | Register a tracked project and issue scoped ingest token |
| Admin | `GET` | `/v1/admin/reports/{slug}` | Full testing analytics report (`JSON` or XSS-safe `HTML` export) |
| Admin | `PATCH` | `/v1/admin/feedback/{id}` | Triage status update with optimistic locking (`expected_version`) |
| Admin | `POST` | `/v1/admin/postmortems` | Record incident & postmortem report for project errors |
| Admin | `GET` | `/v1/admin/dlq` | Inspect or replay dead-letter webhook events |
| Admin | `GET` | `/v1/admin/stream` | Server-Sent Events (SSE) snapshot feed of recent testing events |
