# Operations Guide

## Processes and ports

| Process | Binary | Purpose | Default port |
| --- | --- | --- | --- |
| Server | `tg-s3-server` | S3 gateway (:9000) + management API/console (:9001) | 9000 / 9001 |
| Worker | `tg-s3-worker` | Durable jobs, multipart expiration sweep, periodic reconciliation | none |
| Migrate | `tg-s3-migrate` | `up`, `down [steps|all]`, `status` | none |
| Keygen | `tg-s3-keygen` | Prints fresh base64 32-byte keys | none |
| Manifest export | `tg-s3-manifest-export` | JSONL manifest backup | none |

Compose services: `postgres`, one-shot `migrate`, `server`, `worker`. Migrations
must be applied before server/worker start; both processes refuse to start if
pending migrations exist and print the command to resolve it.

Health and metrics endpoints on the management port:

- `GET /healthz` — liveness, no auth: `{"status":"ok"}`.
- `GET /readyz` — readiness: PostgreSQL ping + backend health (may return 503
  when no active Telegram account is connected).
- `GET /metrics` — Prometheus exposition (no auth; restrict at the network
  layer if needed).
- `GET /` — embedded operator console.

## Configuration reference

Settings come from environment variables; `.env.example` documents Compose
usage. Sizes accept suffixes (`KiB`/`MiB`/`GiB`/`TiB`, `KB`/`MB`/`GB`/`TB`);
durations use Go duration syntax (`30s`, `5m`, `24h`).

| Variable | Default | Notes |
| --- | --- | --- |
| `APP_ENV` | `development` | informational |
| `DATABASE_URL` | — (required) | PostgreSQL connection string |
| `DATABASE_MAX_CONNS` | `10` | pgx pool size |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `LOG_FORMAT` | `text` | `text` or `json` |
| `S3_ADDR` | `:9000` | S3 listen address (Compose fixes internal to `:9000`) |
| `MANAGEMENT_ADDR` | `:9001` | management listen address |
| `PUBLIC_S3_ENDPOINT` | `http://localhost:9000` | used in multipart completion Location and presigned URL generation |
| `PUBLIC_MANAGEMENT_ENDPOINT` | `http://localhost:9001` | informational |
| `S3_REGION` | `us-east-1` | must match SigV4 credential scope region |
| `S3_VIRTUAL_HOST_DOMAIN` | empty | optional virtual-host suffix (`<bucket>.<domain>`); path-style works without it |
| `HTTP_READ_HEADER_TIMEOUT` | `10s` | HTTP server read-header timeout |
| `HTTP_IDLE_TIMEOUT` | `60s` | HTTP keep-alive idle timeout |
| `HTTP_SHUTDOWN_TIMEOUT` | `20s` | graceful shutdown timeout |
| `S3_REQUEST_TIMEOUT` | `0s` | optional global request context timeout; `0` disables (recommended for large transfers) |
| `MANAGEMENT_ADMIN_TOKEN` | — (server required) | bearer token for `/api/v1/*`; constant-time compared |
| `STORAGE_BACKEND` | `telegram` | `telegram` or `filesystem` |
| `STORAGE_CHUNK_SIZE_BYTES` | `16MiB` | application chunk size; each chunk is one backend document; max 1GiB |
| `STORAGE_STAGING_DIR` | `./data/staging` (Compose `/data/staging`) | temp staging files for sealed chunks |
| `STORAGE_STAGING_MAX_BYTES` | `2GiB` | in-process staging budget; exceeding returns 503 `SlowDown` |
| `STORAGE_MAX_CONCURRENT_CHUNKS` | `4` | concurrent chunk processing limit per process |
| `STORAGE_BACKEND_MAX_ATTEMPTS` | `3` | per-chunk backend upload attempts |
| `STORAGE_BACKEND_RETRY_BASE_DELAY` | `500ms` | exponential retry base, capped at 10s |
| `STORAGE_FILESYSTEM_DIR` | `./data/objects` (Compose `/data/objects`) | filesystem backend root |
| `STORAGE_ENCRYPTION_ENABLED` | `true` | optional application-level object encryption |
| `STORAGE_ENCRYPTION_ALGORITHM` | `AES-256-GCM` | only supported value |
| `STORAGE_ENCRYPTION_KEY` | — (required when enabled) | base64 32-byte KEK; optional when disabled (kept for legacy decryption) |
| `STORAGE_ENCRYPTION_PREVIOUS_KEYS` | empty | comma-separated old KEKs for decrypting existing objects during rotation |
| `SECRETS_ENCRYPTION_KEY` | falls back to `STORAGE_ENCRYPTION_KEY` | base64 32-byte key protecting access keys + Telegram sessions; one of the two keys is required |
| `TELEGRAM_API_ID` | — (required for telegram backend) | from my.telegram.org |
| `TELEGRAM_API_HASH` | — (required for telegram backend) | from my.telegram.org |
| `TELEGRAM_MAX_CONCURRENT_TRANSFERS` | `2` | adapter-wide transfer concurrency limit |
| `TELEGRAM_UPLOAD_THREADS` | `4` | MTProto upload pool size / uploader threads |
| `TELEGRAM_DOWNLOAD_THREADS` | `2` | parallel download workers per chunk fetch |
| `S3_MAX_OBJECT_SIZE_BYTES` | `5TiB` | maximum logical object size |
| `S3_MAX_PART_SIZE_BYTES` | `5GiB` | maximum multipart part size |
| `S3_MIN_PART_SIZE_BYTES` | `5MiB` | minimum non-final multipart part size |
| `S3_MAX_PARTS` | `10000` | multipart part number limit |
| `S3_MAX_KEYS` | `1000` | listing max-keys cap |
| `MULTIPART_UPLOAD_TTL` | `168h` | active multipart session lifetime; expired sessions are cleaned |
| `WORKER_CONCURRENCY` | `2` | job worker goroutines |
| `WORKER_POLL_INTERVAL` | `2s` | idle poll interval |
| `WORKER_JOB_LEASE_DURATION` | `5m` | job lease; heartbeat extends every lease/3 |
| `WORKER_JOB_MAX_ATTEMPTS` | `5` | default max attempts for enqueued jobs |
| `WORKER_EXPIRE_SWEEP_INTERVAL` | `5m` | multipart expiration sweep cadence |
| `WORKER_RECONCILE_INTERVAL` | `24h` | periodic reconciliation enqueue cadence; `0s` disables periodic runs (manual reconcile still works) |

Startup validation fails fast with all configuration problems listed together.
Never log or commit `.env`; use a secrets manager or protected host files.

## Management API

All `/api/v1/*` routes require:

```http
Authorization: Bearer <MANAGEMENT_ADMIN_TOKEN>
```

JSON errors have the form
`{"error":{"code":"...","message":"..."}}`. Secrets (access key secrets,
verification codes, passwords) are never returned by list endpoints or logged.

| Method & path | Body / query | Description |
| --- | --- | --- |
| `GET /api/v1/status` | — | backend, encryption status (enabled/algorithm/key_id only), stats, job counts, upload pause state, Telegram accounts |
| `POST /api/v1/users` | `{"email":"..."}` | create active application user |
| `GET /api/v1/users` | — | list users |
| `PATCH /api/v1/users/{id}` | `{"status":"active"|"disabled"}` | enable/disable user |
| `GET /api/v1/users/{id}/access-keys` | — | list non-secret key metadata |
| `POST /api/v1/users/{id}/access-keys` | `{"description":"..."}` | create key; returns `access_key_id` and `secret_access_key` **once** |
| `DELETE /api/v1/access-keys/{accessKeyID}` | — | revoke key (204) |
| `GET /api/v1/buckets` | — | list active buckets |
| `GET /api/v1/channels` | — | list storage channels and health |
| `GET /api/v1/telegram/accounts` | — | list non-secret Telegram account status |
| `POST /api/v1/telegram/login/start` | `{"label":"...","phone":"+..."}` | send MTProto login code; returns `token`, `account_id`, `state`, optional `hint` |
| `POST /api/v1/telegram/login/code` | `{"token":"...","code":"..."}` | submit code; returns `password_required` or `connected` |
| `POST /api/v1/telegram/login/password` | `{"token":"...","password":"..."}` | submit 2FA password |
| `DELETE /api/v1/telegram/login/{token}` | — | cancel pending login |
| `POST /api/v1/telegram/accounts/{id}/health` | — | connectivity/authorization check |
| `POST /api/v1/telegram/accounts/{id}/disconnect` | — | stop client, keep encrypted session |
| `POST /api/v1/telegram/accounts/{id}/reconnect` | — | reconnect using stored session |
| `POST /api/v1/telegram/accounts/{id}/revoke` | — | Telegram logout + erase session/phone ciphertext |
| `GET /api/v1/manifests` | `?bucket=` optional | stream versioned manifests JSONL |
| `GET /api/v1/objects/{id}` | — | inspect object manifest/chunks by internal object UUID |
| `GET /api/v1/jobs` | `?status=&type=&limit=` | list recent jobs |
| `POST /api/v1/jobs/{id}/retry` | — | reset a `failed` job to `pending` |
| `POST /api/v1/jobs/{id}/cancel` | — | cancel a `pending` job |
| `POST /api/v1/reconcile` | `{}` or `{"bucket":"name"}` (empty body = all) | enqueue reconcile/channel check/verify jobs; returns `{"enqueued":n}` (202) |
| `POST /api/v1/system/uploads-pause` | `{"paused":true|false}` | pause/resume new uploads (503 ServiceUnavailable for new Put/CreateMultipart) |
| `GET /api/v1/audit` | `?limit=` | recent audit events |
| `POST /api/v1/presign` | `{"access_key_id":"...","method":"GET","bucket":"...","key":"...","expires_seconds":3600}` | generate a presigned S3 URL (method GET/PUT/HEAD/DELETE; max 7 days) |

Typical bootstrap with curl:

```bash
BASE=http://localhost:9001
TOKEN="$MANAGEMENT_ADMIN_TOKEN"

curl -sS -X POST "$BASE/api/v1/users" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"email":"me@example.com"}'
# capture id, then:
curl -sS -X POST "$BASE/api/v1/users/<user-id>/access-keys" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"description":"laptop"}'
# response includes secret_access_key ONCE
```

The embedded console at `GET /` offers the same workflows (token stored in
browser sessionStorage only).

## Background jobs and reconciliation

The worker claims jobs with `FOR UPDATE SKIP LOCKED`, leases them, extends
leases via heartbeat for long work, and on failure schedules exponential
backoff (5s, 10s, ... capped 5m) until `max_attempts`, then marks `failed`.
Expired leases from crashed workers are reclaimed. Duplicate `dedupe_key`
pending/running jobs are ignored (`ON CONFLICT DO NOTHING`).

Job types: `delete_object`, `delete_chunk_refs`, `cleanup_upload_session`,
`expire_upload_sessions`, `verify_object`, `reconcile_bucket`, `check_channel`.
See [architecture.md](architecture.md) for responsibilities.

Reconciliation behavior:

- `verify_object` reads every chunk from the backend, decrypts it (when
  applicable), verifies plaintext size + chunk SHA-256 + whole-object/manifest
  checksum. On any failure (missing message/document, corrupt bytes, decryption
  failure, missing key) the object becomes `DEGRADED`, an audit event
  `object.degraded` is recorded, and it is hidden from S3 (`NoSuchKey`) until
  verification passes again (audit `object.recovered`). It never silently
  reports damaged data healthy.
- `reconcile_bucket` enqueues `verify_object` per live object.
- Full reconciliation (`POST /api/v1/reconcile` with `{}`) enqueues
  `reconcile_bucket` per active bucket and `check_channel` per active channel.
- Periodic reconciliation runs every `WORKER_RECONCILE_INTERVAL` (default
  24h); multipart expiration sweeps every `WORKER_EXPIRE_SWEEP_INTERVAL`.

Retry a dead-letter job:

```bash
curl -sS -X POST "$BASE/api/v1/jobs/<job-id>/retry" -H "Authorization: Bearer $TOKEN"
```

Stuck/degraded object triage: inspect `GET /api/v1/objects/{id}` and
`GET /api/v1/manifests`, check channel/message existence in Telegram, restore
missing messages where possible, then re-run reconciliation. Objects superseded
or deleted normally become `DELETED` after cleanup jobs succeed.

## Observability

Structured logs (`LOG_FORMAT=json` recommended for production) include a
`request_id` on S3 requests (`x-amz-request-id` response header / `request_id`
log attribute), backend/worker component fields, errors, retries, and job
outcomes. Secrets, bodies, login codes/passwords, session strings, and
presigned URLs/signatures are never logged. Successful S3 requests log at
debug; 4xx at warn; 5xx at error.

Prometheus metrics (`GET /metrics` on management port):

- `tgs3_http_requests_total{service,method,status}` and
  `tgs3_http_request_duration_seconds` (management API)
- `tgs3_s3_requests_total{method,status}`,
  `tgs3_s3_errors_total{code}`,
  `tgs3_s3_request_bytes_total`,
  `tgs3_s3_response_bytes_total`
- Listable `tgs3_jobs_total{type,result}`, `tgs3_job_failures_total` metrics and
  structured worker logs (including Telegram flood-wait warnings with
  operation and wait duration)
- Go runtime/process collectors

Operational counters (`GET /api/v1/status`): bucket/object/degraded/upload
counts, logical bytes, estimated backend bytes, chunk count, active uploads,
channels missing/error, staging bytes in use, job counts by status/type.

Suggested alerts: `objects_degraded > 0`, `channels_missing > 0`, failed jobs
growing, queue pending age/lag, readiness failures, staging saturation, TLS
certificate expiry.

## Troubleshooting

| Symptom | Checks |
| --- | --- |
| Server exits with "pending migrations" | Run `tg-s3-migrate up` (Compose `migrate` service) |
| Startup error about `STORAGE_ENCRYPTION_KEY` | Enable requires base64 32-byte key (`tg-s3-keygen`) or set `STORAGE_ENCRYPTION_ENABLED=false` |
| Upload returns 403 `InvalidAccessKeyId`/`SignatureDoesNotMatch` | Key revoked/user disabled; secret mismatch; region must equal `S3_REGION`; clock skew >15m for header auth; presigned URL expired |
| Upload returns 503 `ServiceUnavailable` | `uploads_paused` is enabled via management API/console |
| Upload returns 503 `SlowDown` | Staging budget exhausted; reduce concurrency or raise `STORAGE_STAGING_MAX_BYTES` |
| Upload fails 500 with "no active connected storage account" | Authorize Telegram account via console/API; check `/api/v1/telegram/accounts` health; verify API ID/hash |
| Telegram login errors | Check API credentials, phone format, 2FA hint, rate limits (`PHONE_NUMBER_FLOOD`); cancel/restart login token after 10 min expiry |
| `DEGRADED` objects after closing encryption key | Restore matching KEK/previous key config; re-run reconcile |
| Download aborted mid-stream | Check server/worker logs for chunk corrupt/decrypt/backend error; run reconciliation |
| Readiness 503 with Telegram backend | No active connected Telegram account yet, or Telegram network unreachable |
| Presigned URL 403 | URL expired, access key revoked/user disabled, clock issues, or URL query parameters modified |
| Manifest/backup restore fails | Ensure same `SECRETS_ENCRYPTION_KEY`; database user/db names match; run migrations |

## Scaling and distributed path

The preview targets single-node Compose: one Postgres, one server, one worker.
Package boundaries (`internal/s3`, `internal/storage/core`,
`internal/storage/backend`, `internal/jobs`, `internal/management`) are kept
independent so components can be split or scaled later. Before distributed
deployment, measure real requirements; note Telegram account-level rate limits
and session sharing constraints, and add authenticated internal service
communication. Horizontal S3 gateway scaling is safe with the shared PostgreSQL
state (advisory locks prevent duplicate channel provisioning and object commit
races) once staging volume and connection limits are sized accordingly; worker
concurrency is lease-protected. Multiple Telegram clients sharing one MTProto
session across many processes should be validated against Telegram behavior
first.
