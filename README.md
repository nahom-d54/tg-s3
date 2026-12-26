# tg-s3

> **Status: experimental.** Self-hosted, S3-compatible object storage backed by
> private Telegram channels (MTProto user sessions). It is intended for
> homelabs, experimentation, and personal infrastructure. Do not treat Telegram
> as an S3-equivalent durability or availability guarantee.

tg-s3 exposes an ordinary S3 HTTP API while storing object chunks as documents
in private Telegram channels. S3 clients never see Telegram channel IDs, message
IDs, file references, MTProto sessions, or chunk layouts.

The architecture is a storage system with a pluggable Telegram adapter — not a
Telegram app wrapped in an S3 facade. Metadata lives in PostgreSQL, object
manifests are versioned and exportable, and a filesystem backend is included
for development and small deployments without Telegram.

## Highlights

- **S3 gateway**: AWS Signature Version 4 (header and presigned query auth),
  bucket and object operations, `ListObjectsV2` pagination/delimiters,
  multipart upload lifecycle, range and conditional requests, `CopyObject`,
  batch `DeleteObjects`, and `aws-chunked` streaming payloads with trailing
  checksums (works with AWS SDK for Go v2).
- **Telegram MTProto backend** using [`gotd/td`](https://github.com/gotd/td):
  private broadcast channel per bucket, one application chunk per finalized
  document message, deterministic `random_id` for idempotent retries, encrypted
  session storage, interactive login with 2FA via the management API/console,
  and automatic file-reference refresh during downloads.
- **Optional application-level encryption**: AES-256-GCM envelope encryption
  with a unique DEK per object wrapped by an administrator-controlled KEK.
  Encryption is strictly optional: set `STORAGE_ENCRYPTION_ENABLED=true` or
  `false`. Existing encrypted objects remain readable when the KEK is present,
  and plaintext objects remain readable when encryption is later enabled.
- **PostgreSQL metadata and durable jobs**: explicit object state machine,
  generations for safe overwrites, versioned manifest export, deduplicated
  PostgreSQL job queue with leases, retries, heartbeats, and dead-letter state.
- **Reconciliation**: full chunk retrieval, decryption, and SHA-256 verification
  with automatic `DEGRADED` marking — damaged objects are never silently
  reported healthy.
- **Security**: S3 secret keys and Telegram sessions are always encrypted at
  rest with AES-256-GCM and per-record AAD; bucket ownership is enforced per
  application user; audit events cover administrative actions; no secrets are
  logged.
- **Operations**: embedded operator console (a separate Next.js dashboard is
  deferred future work), management REST API, Prometheus metrics, structured
  logs, pause/resume uploads, manifest export, backup/restore scripts, Docker
  Compose deployment, and a `tg-s3-migrate` command.

## Architecture (single-node deployment)

```text
 S3 clients (AWS CLI, SDKs, rclone)
        │  SigV4 / presigned / aws-chunked
        ▼
 ┌───────────────────┐        ┌────────────────────────────┐
 │  S3 Gateway       │        │  Management API + Console  │
 │  :9000            │        │  :9001 /healthz /metrics   │
 └─────────┬─────────┘        └─────────────┬──────────────┘
           │                                │
           └───────────────┬────────────────┘
                           ▼
                 ┌──────────────────┐
                 │   Storage Core   │  auth, chunking, optional AES-256-GCM,
                 │                  │  checksums, manifests, generations
                 └────────┬─────────┘
              ┌───────────┴────────────┐
              ▼                        ▼
   ┌────────────────────┐    ┌──────────────────┐
   │ Storage Backends   │    │ PostgreSQL       │
   │ Telegram MTProto   │    │ metadata + jobs  │
   │ Filesystem (dev)   │    └──────────────────┘
   └─────────┬──────────┘             ▲
             ▼                        │
   Telegram private channels     ┌────┴─────────────┐
   (document messages)           │ Background Worker│
                                 │ cleanup/verify/  │
                                 │ reconcile/expire │
                                 └──────────────────┘
```

See [docs/architecture.md](docs/architecture.md) for data flow, schema, and
design details.

## Quick start with Docker Compose

Prerequisites: Docker Engine with Compose v2. Telegram use requires your own
`api_id` and `api_hash` from <https://my.telegram.org> (review Telegram's terms
and platform limitations in [docs/telegram-backend.md](docs/telegram-backend.md)).

```bash
cp .env.example .env
```

Edit `.env`:

1. Set a strong `POSTGRES_PASSWORD` and a long random `MANAGEMENT_ADMIN_TOKEN`
   (for example `openssl rand -hex 32`).
2. Generate encryption keys:

   ```bash
   # with Go installed
   go run ./cmd/keygen
   # or after the first build
   docker compose run --rm --no-deps -T server /usr/local/bin/tg-s3-keygen
   ```

   Put the output into `STORAGE_ENCRYPTION_KEY` and `SECRETS_ENCRYPTION_KEY` in
   `.env`. Keep them backed up separately from database backups.

3. Choose the backend:
   - **Telegram (default)**: set `STORAGE_BACKEND=telegram`, `TELEGRAM_API_ID`,
     and `TELEGRAM_API_HASH`.
   - **Filesystem (quick trial without Telegram)**: set
     `STORAGE_BACKEND=filesystem` and leave Telegram fields empty.

4. Start the stack:

   ```bash
   docker compose up -d --build
   docker compose ps
   ```

   The `migrate` service runs `tg-s3-migrate up` before `server` and `worker`
   start. Management UI and API are on <http://localhost:9001>; the S3 endpoint
   is <http://localhost:9000>.

5. Open <http://localhost:9001>, paste `MANAGEMENT_ADMIN_TOKEN`, and:
   - create a user and an access key (the secret is displayed once),
   - for Telegram: expand **Connect a Telegram account**, submit phone number,
     login code, and 2FA password if requested.

   The same flow is available via the REST API (see
   [docs/operations.md](docs/operations.md)).

6. Use any S3 client. Example with AWS CLI v2:

   ```bash
   export AWS_ACCESS_KEY_ID=TGS3...
   export AWS_SECRET_ACCESS_KEY=...
   export AWS_DEFAULT_REGION=us-east-1

   aws --endpoint-url http://localhost:9000 s3api create-bucket --bucket demo
   aws --endpoint-url http://localhost:9000 s3 cp ./file.bin s3://demo/file.bin
   aws --endpoint-url http://localhost:9000 s3 cp s3://demo/file.bin ./downloaded.bin
   aws --endpoint-url http://localhost:9000 s3 ls s3://demo/
   ```

   Use **path-style addressing** for custom S3 endpoints (AWS SDK for Go v2:
   `UsePathStyle = true`; rclone: `force_path_style = true`). If a client
   always uses virtual-host style, set `S3_VIRTUAL_HOST_DOMAIN` (for example
   `localhost`) and route `<bucket>.<domain>` to the gateway.

## Optional encryption

Object data encryption is controlled by two settings:

```dotenv
# Application-level encryption
STORAGE_ENCRYPTION_ENABLED=true
STORAGE_ENCRYPTION_ALGORITHM=AES-256-GCM
STORAGE_ENCRYPTION_KEY=<base64-encoded-32-byte-key>
```

To store **new** objects without application-level encryption:

```dotenv
STORAGE_ENCRYPTION_ENABLED=false
```

Important details:

- `SECRETS_ENCRYPTION_KEY` (or a key derived from `STORAGE_ENCRYPTION_KEY`) is
  still required because S3 secret keys and Telegram MTProto sessions are always
  encrypted at rest, independently of object-data encryption. In the provided
  Compose `.env` both keys are set, so flipping only
  `STORAGE_ENCRYPTION_ENABLED=false` is sufficient to disable object-data
  encryption.
- Encryption is a **per-object** decision recorded in the object's manifest
  (`{"enabled": true|false, ...}`). Turning encryption on or off does not
  rewrite existing objects.
- Encrypted objects stay readable when encryption is disabled **if** the KEK
  that wrapped their DEKs is still configured (`STORAGE_ENCRYPTION_KEY` or
  `STORAGE_ENCRYPTION_PREVIOUS_KEYS`). Without the key, reads fail with a clear
  key-unavailable error and reconciliation marks the object `DEGRADED`.
- Plaintext objects created while disabled remain readable after enabling
  encryption.
- Losing the KEK makes encrypted objects permanently unrecoverable. Back it up
  offline. See [docs/security.md](docs/security.md) and
  [docs/backups-and-recovery.md](docs/backups-and-recovery.md).

## Local development without Compose

```bash
# 1. PostgreSQL
docker run -d --name tg-s3-dev-pg -p 5432:5432 \
  -e POSTGRES_USER=tgs3 -e POSTGRES_PASSWORD=tgs3 -e POSTGRES_DB=tgs3 \
  postgres:17-alpine

# 2. Migrations
export DATABASE_URL='postgres://tgs3:tgs3@localhost:5432/tgs3?sslmode=disable'
go run ./cmd/migrate up

# 3. Generate keys and configure a filesystem backend for a quick trial
go run ./cmd/keygen

export STORAGE_BACKEND=filesystem
export STORAGE_ENCRYPTION_ENABLED=true
export STORAGE_ENCRYPTION_ALGORITHM=AES-256-GCM
export STORAGE_ENCRYPTION_KEY=<key from keygen>
export SECRETS_ENCRYPTION_KEY=<key from keygen>
export MANAGEMENT_ADMIN_TOKEN=dev-admin-token
export STORAGE_STAGING_DIR=./data/staging
export STORAGE_FILESYSTEM_DIR=./data/objects

# 4. Run server and worker in separate terminals
go run ./cmd/server
go run ./cmd/worker
```

The API and console are then at <http://localhost:9001>, S3 at
<http://localhost:9000>.

## Testing

```bash
# Unit tests (integration tests skip when TEST_DATABASE_URL is not set)
go test ./...

# Unit + PostgreSQL integration tests (core, multipart, S3 with AWS SDK Go v2,
# management API, job queue, worker, encrypted Telegram session storage)
TEST_DATABASE_URL='postgres://tgs3:tgs3@localhost:5432/tgs3?sslmode=disable' \
  go test -count=1 ./...
```

Integration tests take a shared PostgreSQL advisory lock and truncate the
public schema, so point `TEST_DATABASE_URL` at a dedicated test database.

## Repository layout

```text
cmd/
  server/            S3 gateway + management API + embedded console
  worker/            durable background job worker
  migrate/           PostgreSQL migration CLI (up/down/status)
  keygen/            generates base64 32-byte encryption keys
  manifest-export/   versioned manifest JSONL export CLI
internal/
  auth/              users and encrypted S3 access keys
  config/            validated environment configuration
  database/          pgx pool + embedded migration runner
  jobs/              PostgreSQL job queue (leases, retries, dedupe)
  management/        operator REST API + embedded dashboard
  observability/     structured logging + Prometheus metrics
  s3/                S3 HTTP handlers, SigV4, aws-chunked, XML, ranges
  security/          SecretBox + key generation
  storage/
    backend/         pluggable backend contract
      telegram/      MTProto adapter + session manager + login flows
      filesystem/    local directory backend (dev/small deployments)
    chunking/        bounded chunk reader
    core/            object lifecycle, multipart, cleanup, reconciliation
    encryption/      optional AES-256-GCM envelope encryption keyring
    manifest/        versioned manifest format + export
  worker/            worker pool + periodic maintenance
migrations/          embedded SQL migrations
docs/                architecture, compatibility, security, operations, recovery
scripts/             secret generation, changelog extraction, PostgreSQL backup/restore
deploy/              example rclone/AWS CLI configurations
.github/             CI + tag-triggered release workflows, issue/PR templates, Dependabot
docker-compose.yml   single-node deployment
Dockerfile           multi-stage image with all binaries
Makefile             build, test, migrate, docker, backup helpers
CHANGELOG.md         Keep a Changelog history (agents must update Unreleased)
CONTRIBUTING.md      contribution, coding, review, and release process
AGENTS.md            rules and mandatory changelog instructions for AI agents
```

## Documentation & community

- [Architecture](docs/architecture.md)
- [S3 compatibility matrix](docs/s3-compatibility.md)
- [Security and optional encryption](docs/security.md)
- [Telegram backend setup and limitations](docs/telegram-backend.md)
- [Backups and recovery](docs/backups-and-recovery.md)
- [Operations, configuration, and management API](docs/operations.md)
- [Development guide](docs/development.md)
- [Changelog](CHANGELOG.md)
- [Contributing guide](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Support](SUPPORT.md)
- [AI agent instructions](AGENTS.md)

## Explicit limitations and risks

- Telegram can change or restrict MTProto/API behavior at any time; the adapter
  is an isolated boundary to contain that risk, not eliminate it.
- Flood waits, account restrictions, and throughput variability are real.
  tg-s3 retries and backs off, but offers no guaranteed throughput or uptime.
- Telegram channels and messages can be deleted manually; manifests plus
  reconciliation detect missing data, and independent backups are your
  responsibility.
- PostgreSQL is the metadata source of truth. Back up the database, exported
  manifests, and encryption keys separately.
- Losing encryption keys makes encrypted objects unrecoverable.
- The project does not claim Telegram provides S3-equivalent durability, and
  technical feasibility does not establish permission to use Telegram for this
  purpose. Review Telegram's current API terms before production use.
- Versioning, lifecycle rules, bucket policies, ACLs, tagging, Object Lock,
  multi-range GET, and some other S3 features are not implemented. See the
  [compatibility matrix](docs/s3-compatibility.md).

## License

MIT — see [LICENSE](LICENSE).
