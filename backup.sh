#!/usr/bin/env bash
# Nightly-style Postgres backup for the compose deployment.
# Usage: ./backup.sh [backup-dir]   (default: ./backups)
set -euo pipefail
cd "$(dirname "$0")"

BACKUP_DIR="${1:-./backups}"
mkdir -p "$BACKUP_DIR"

# Load POSTGRES_* from .env if present (without sourcing arbitrary code).
POSTGRES_USER="${POSTGRES_USER:-testbench}"
POSTGRES_DB="${POSTGRES_DB:-testbench}"
if [[ -f .env ]]; then
  while IFS='=' read -r key value; do
    case "$key" in
      POSTGRES_USER) POSTGRES_USER="$value" ;;
      POSTGRES_DB) POSTGRES_DB="$value" ;;
    esac
  done < .env
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="$BACKUP_DIR/testbench-$STAMP.sql.gz"

docker compose exec -T postgres pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" | gzip > "$OUT"
echo "backup written: $OUT"

# Keep the newest 7 backups.
ls -t "$BACKUP_DIR"/testbench-*.sql.gz 2>/dev/null | tail -n +8 | xargs -r rm -f
