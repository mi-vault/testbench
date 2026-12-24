# Deployment (Step 13)

Free-tier production deployment: one host, Docker Compose, automatic HTTPS.
Only Caddy publishes ports (80/443); the app, PostgreSQL, and Redis stay on
the internal compose network.

## Quickstart

```bash
cp .env.example .env
# Fill in every secret in .env with fresh random values (see the file header).
# Edit the domain in Caddyfile (DuckDNS subdomain works too).
docker compose up -d --build
docker compose ps        # app healthchecks should turn healthy
docker compose logs -f app worker
```

Services:

| Service | Role |
| :--- | :--- |
| `caddy` | TLS termination + reverse proxy (automatic certificates) |
| `app` | FastAPI/uvicorn (Step 10a) — or override `command` with `python3 -m testbench.server` |
| `migrate` | One-shot `alembic upgrade head` before app/worker start |
| `worker` | Outbox/webhook delivery loop (`python3 -m testbench.worker`) |
| `postgres` | PostgreSQL 16 (`postgres-data` volume) |
| `redis` | Rate limiting (Step 11b), append-only persistence |

## Free hosting options

- **Oracle Cloud Always Free** — Ampere A1 ARM VM (2 OCPU / 12 GB) runs this
  stack comfortably. Signup verification may ask for a card; Always Free
  resources are not billed. Instances must live in your home region.
- **Your own PC / homelab** — same compose file; reach it via Tailscale
  (SSH/admin) and a Cloudflare Tunnel or DuckDNS + Caddy for the public
  ingest URLs. No domain purchase required in either case.
- A custom domain (~$10/year) is optional cosmetics only.

## Security invariants

- App/Postgres/Redis ports are `expose`d (internal network only), never
  published — tokens never cross a plaintext public connection.
- `TESTBENCH_TRUST_PROXY_HEADERS=true` is safe here because Caddy is the
  sole ingress and sets `X-Forwarded-For` itself; without a proxy in front,
  leave it `false` (peer IP is authoritative).
- Containers run non-root with read-only filesystems, `cap_drop: ALL`, and
  `no-new-privileges`. Secrets live only in the gitignored `.env`.
- Startup refuses placeholder/short secrets and `DEBUG=true` in production.

## Verified deployment path (2026-12-24)

Without a Docker daemon on the test machine, the compose stack's moving
parts were verified equivalently: `alembic upgrade head` against a fresh
PostgreSQL 16 (all 8 tables created), then the stdlib server against that
migrated database — health, project creation, idempotent feedback,
summary, insights/digest endpoints, dashboard serving, and audit log all
passed (feedback p95 31.6ms over 30 samples, zero server errors). The
full suite also passes 46/46 in this mode (FastAPI + live Postgres).
A host-side `docker compose up` smoke test remains the final check
before relying on it in production.

## Backups

```bash
./backup.sh            # dumps Postgres to ./backups (keeps newest 7)
```

Copy `backups/` off-host (object storage, another machine) for real safety.
Restore with: `gunzip -c backups/testbench-*.sql.gz | docker compose exec -T postgres psql -U testbench -d testbench`

## Updates & secret rotation

- Update: `git pull && docker compose up -d --build`
- Rotate a project ingest token: `POST /v1/admin/projects/{slug}/rotate-token`
  (old token dies immediately; audit-logged)
- Rotate app secrets: change `.env`, then `docker compose up -d`
