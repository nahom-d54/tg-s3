# Development Guide

## Requirements

- Go 1.26+ (module uses Go 1.26)
- PostgreSQL 15+ (developed/tested against PostgreSQL 17)
- Docker (for integration tests, Compose, and optional container builds)
- Optional: AWS CLI v2 / rclone for manual client checks

## Build and run

```bash
go build ./...
go run ./cmd/server       # S3 :9000 + management :9001
go run ./cmd/worker       # background jobs
go run ./cmd/migrate status
go run ./cmd/keygen
go run ./cmd/manifest-export --bucket demo
```

`Makefile` wraps the same commands (`make build`, `make test`,
`make test-integration`, `make migrate-up`, `make keys`, `make up`, ...).

## Tests

```bash
# Unit tests (PostgreSQL integration tests skip automatically)
go test ./...

# All tests including PostgreSQL integration tests
# (use a dedicated database: tests truncate the public schema and serialize
# across packages with a PostgreSQL advisory lock)
docker run -d --name tg-s3-test-pg -p 55432:5432 \
  -e POSTGRES_USER=tgs3 -e POSTGRES_PASSWORD=tgs3 -e POSTGRES_DB=tgs3 \
  postgres:17-alpine

TEST_DATABASE_URL='postgres://tgs3:tgs3@localhost:55432/tgs3?sslmode=disable' \
  go test -count=1 ./...
```

Test coverage highlights:

- `internal/config`: env parsing/validation (encryption enabled/disabled,
  algorithm/key validation, Telegram credential requirement, size parsing).
- `internal/security`: SecretBox round-trip/tamper/AAD/key rotation, key
  generation.
- `internal/storage/encryption`: envelope round-trip, unique nonces, tamper/AAD
  failure, disabled mode, legacy decryption with disabled keyring + key,
  previous-key rotation, missing-key errors.
- `internal/storage/chunking`: boundary cases, error propagation.
- `internal/storage/backend/filesystem`: put/get/range/delete/idempotency/path
  traversal.
- `internal/storage/backend/telegram`: range writer, deterministic random IDs,
  filename sanitization, message/channel extraction, memory/db session storage
  encryption + account-bound AAD, manager account listing.
- `internal/storage/core` (PostgreSQL): Put/Get/Head/range/overwrite
  generations, conditional replacement safety, listing prefix/delimiter/
  continuation pagination, multipart replacement/complete/abort/expiration,
  checksums, corruption detection + reconciliation recovery, encryption mode
  transitions, manifests, pause, stats.
- `internal/s3`: range parsing, `aws-chunked` signed chunks and unsigned trailer
  checksum verification, payload verifier; **real AWS SDK for Go v2**
  integration tests over HTTPS for bucket/object/multipart/copy/presign/
  conditional/streaming upload/delete flows, access control, disabled
  encryption mode.
- `internal/s3/sigv4`: signature verification against AWS SDK signer, skew/scope
  validation, presigned URL round-trip/expiry/tamper.
- `internal/management` (PostgreSQL): auth, health/readiness/metrics, users,
  access keys, presign fetch through S3, cross-tenant denial, manifests,
  objects, pause, reconcile, job retry, audit secret redaction, Telegram
  unavailable behavior.
- `internal/jobs` (PostgreSQL): dedupe, claim, lease expiry reclaim, retry
  backoff, dead-letter, retry/cancel/stats.
- `internal/worker` (PostgreSQL): worker cleans deleted objects, verifies
  objects, and stops promptly on cancellation.

## Repository conventions

- SQL migrations live in `migrations/NNNN_name.sql` with a `-- +migrate Down`
  section; they are embedded via `migrations/embed.go` and applied by
  `internal/database/migrate.go` using the PostgreSQL simple protocol for
  multi-statement migrations under an advisory lock. Never edit an applied
  migration; add a new one.
- Storage backend contract lives in `internal/storage/backend/backend.go`.
  Backends own physical container provisioning, document put/get/delete,
  channel checks, and health; the core owns metadata, chunking, encryption,
  manifests, retries, and lifecycle. A new backend (e.g., S3) implements the
  interface and registers metadata conventions for `storage_channels` without
  changing S3 handlers.
- Optional encryption mode is decided per new object/session by
  `Keyring.NewObjectCrypto`; reads always follow the persisted metadata. Keep
  that property when changing encryption code.
- S3 wire behavior lives in `internal/s3`; error mapping in
  `internal/s3/errors.go`; XML shapes in `xml.go`. Preserve canonical request
  semantics when touching SigV4 (path escaping, query encoding, whitespace
  normalization) and update tests.
- Logs use `log/slog`; never log credentials, session strings, login codes,
  passwords, presigned signatures, object contents, or encryption keys.
- Commit generated/large local files are ignored via `.gitignore`/`.dockerignore`.

## Manual client checks

AWS CLI v2:

```bash
export AWS_ACCESS_KEY_ID=...
export AWS_SECRET_ACCESS_KEY=...
export AWS_DEFAULT_REGION=us-east-1
export AWS_EC2_METADATA_DISABLED=true
aws --endpoint-url http://localhost:9000 s3api create-bucket --bucket demo
aws --endpoint-url http://localhost:9000 s3api put-object --bucket demo --key hello.txt --body ./hello.txt
aws --endpoint-url http://localhost:9000 s3api get-object --bucket demo --key hello.txt ./out.txt
```

rclone (path-style for custom endpoint):

```ini
[local-s3]
type = s3
provider = Other
access_key_id = TGS3...
secret_access_key = ...
endpoint = http://localhost:9000
region = us-east-1
force_path_style = true
```

`go run ./cmd/manifest-export --out manifests.jsonl` is useful while developing
to inspect object/chunk metadata.

## Releasing / container image

`docker build --build-arg VERSION=$(git describe --tags --always) -t tg-s3:dev .`
builds all binaries in a multi-stage image (`golang:1.26-alpine` →
`alpine:3.22`, non-root user UID 10001). Compose uses the same image for
`migrate`, `server`, and `worker` services with different commands.
