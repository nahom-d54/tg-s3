#!/usr/bin/env bash
# Backs up PostgreSQL metadata and exports versioned object manifests into a
# timestamped directory. Encryption keys are NOT included and must be backed up
# separately in a secure offline location.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source <(sed 's/\r$//' .env)
  set +a
fi
BACKUP_DIR="${1:-backups}"
mkdir -p "$BACKUP_DIR"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
PG_USER="${POSTGRES_USER:-tgs3}"
PG_DB="${POSTGRES_DB:-tgs3}"
DUMP="$BACKUP_DIR/postgres-$TS.dump"
MANIFESTS="$BACKUP_DIR/manifests-$TS.jsonl"

echo "Dumping PostgreSQL database '$PG_DB'..."
docker compose exec -T postgres pg_dump -U "$PG_USER" -d "$PG_DB" --format=custom --no-owner > "$DUMP"

echo "Exporting versioned manifests..."
docker compose run --rm --no-deps -T worker /usr/local/bin/tg-s3-manifest-export > "$MANIFESTS"

(
  cd "$BACKUP_DIR"
  sha256sum "postgres-$TS.dump" "manifests-$TS.jsonl" > "SHA256SUMS-$TS.txt"
)
echo "Backup written to $BACKUP_DIR:"
ls -lh "$DUMP" "$MANIFESTS"
echo "REMINDER: back up STORAGE_ENCRYPTION_KEY, SECRETS_ENCRYPTION_KEY, and previous keys separately."
echo "Without the keys, encrypted object data cannot be recovered."
