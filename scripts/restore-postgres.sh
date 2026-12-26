#!/usr/bin/env bash
# Restores a pg_dump custom-format backup into the Compose PostgreSQL service.
# Usage: scripts/restore-postgres.sh <path/to/postgres-YYYYMMDDTHHMMSSZ.dump>
# Set FORCE=1 to skip the interactive confirmation.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -lt 1 ]]; then
  echo "usage: $0 <postgres-dump-file>" >&2
  exit 1
fi
DUMP="$1"
if [[ ! -f "$DUMP" ]]; then
  echo "backup file not found: $DUMP" >&2
  exit 1
fi
if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source <(sed 's/\r$//' .env)
  set +a
fi
if [[ "${FORCE:-0}" != "1" ]]; then
  read -r -p "This will replace metadata in the tg-s3 PostgreSQL database. Continue? [y/N] " answer
  [[ "$answer" =~ ^[Yy]$ ]] || { echo "aborted"; exit 1; }
fi
PG_USER="${POSTGRES_USER:-tgs3}"
PG_DB="${POSTGRES_DB:-tgs3}"

echo "Stopping server and worker..."
docker compose stop server worker || true
docker compose up -d --wait postgres

echo "Restoring $DUMP into '$PG_DB'..."
docker compose exec -T postgres pg_restore -U "$PG_USER" -d "$PG_DB" --clean --if-exists --no-owner < "$DUMP"

echo "Running migrations (in case the backup is older than the current schema)..."
docker compose run --rm --no-deps -T worker /usr/local/bin/tg-s3-migrate up

echo "Starting server and worker..."
docker compose up -d server worker
echo "Restore complete. Run reconciliation from the management API/console and verify objects."
