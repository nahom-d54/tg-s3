#!/usr/bin/env bash
# Prints fresh base64-encoded 32-byte keys for STORAGE_ENCRYPTION_KEY and
# SECRETS_ENCRYPTION_KEY. Works with Go installed or via the container image.
set -euo pipefail
cd "$(dirname "$0")/.."
if command -v go >/dev/null 2>&1; then
  exec go run ./cmd/keygen
fi
if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source <(sed 's/\r$//' .env)
  set +a
fi
docker compose run --rm --no-deps -T server /usr/local/bin/tg-s3-keygen
