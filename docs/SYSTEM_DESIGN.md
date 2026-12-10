# TestBench — System Design & Production Patterns

```mermaid
flowchart LR
    Testers["Testers / SDKs (mibicc, foresteye)"] -->|HTTPS + Rate Limit + Idempotency| PublicAPI["Public Ingest (/v1/feedback, /v1/errors)"]
    Admin["Maintainer"] -->|Bearer Admin Token| AdminAPI["Admin Board (/v1/admin/*)"]
    PublicAPI --> SQL["PostgreSQL / SQLite (Indexed + Optimistic Lock)"]
    AdminAPI --> Cache["TTL Metrics Cache / Redis"]
    Cache --> SQL
    SQL --> Outbox["Transactional Outbox + Backoff + DLQ"]
    Outbox -->|HMAC-SHA256 Signed Webhook| Alerts["QStash / WhatsApp Meta Graph / Slack"]
```

## Architecture & Scalability Roadmap

| Concern | Implementation in Core | Scale-Out Extension (Postgres / Redis / Cloud) |
| :--- | :--- | :--- |
| **Database Indexing & N+1** | Explicit composite indexes in [db/schema.sql](../db/schema.sql) and single-pass SQL `GROUP BY` aggregations | Partition `error_events` monthly by `created_at`; route `GET /summary` and `GET /reports` to Read Replicas |
| **Connection Pooling** | Thread-safe SQLite connection manager for zero-dep local runs | `psycopg_pool` / PgBouncer transaction pooling |
| **Caching & Rate Limits** | In-memory TTL summary cache invalidated on write + `SlidingWindowRateLimiter` | Redis sorted-set sliding window + short-TTL KPI cache |
| **Concurrency & Consistency** | `version` column (`UPDATE ... WHERE id=? AND version=?`) preventing lost triage updates; `Idempotency-Key` | Distributed lease locks (`SET NX PX`) for single-leader cron/worker runs |
| **Reliable Async Delivery** | Transactional outbox -> exponential backoff (`base * 2^attempt`) -> Dead Letter Queue (DLQ) + manual replay | Upstash QStash / Kafka consumers with circuit breakers & per-target timeouts |
| **Live Monitoring & Oncall** | Server-Sent Events (`text/event-stream`) feed + Postmortem records | WebSocket fanout over Redis Pub/Sub + Meta Graph API WhatsApp template alerts |
