# Architecture

tg-s3 is a modular, single-node object storage system designed so its storage
adapter, metadata model, encryption, and S3 interface can be separated or
extended later. The first release runs everything as two Go processes
(`tg-s3-server` and `tg-s3-worker`) plus PostgreSQL, compiled from one
repository.

## Core principle

> Build a storage system with a Telegram storage adapter, not a Telegram
> application wrapped in an S3 API.

Packages are separated along those boundaries:

| Package | Responsibility |
| --- | --- |
| `internal/s3` | S3 HTTP surface: SigV4, presigned auth, `aws-chunked` decoding, XML, routing, ranges, conditional headers |
| `internal/auth` | Application users and S3 access keys; secret keys encrypted at rest |
| `internal/storage/core` | Object lifecycle, generation/overwrite semantics, chunking orchestration, checksums, manifests, multipart, cleanup, reconciliation |
| `internal/storage/encryption` | Optional envelope encryption keyring (AES-256-GCM, per-object DEK, KEK wrapping) |
| `internal/storage/backend` | Pluggable backend contract (`PutObject`, `GetObject`, `DeleteObject`, `ProvisionChannel`, `CheckChannel`, `Health`) |
| `internal/storage/backend/telegram` | MTProto implementation using `gotd/td`, encrypted sessions, login flows, channel/document operations, file-reference refresh |
| `internal/storage/backend/filesystem` | Local directory backend for development/testing/small deploys |
| `internal/jobs`, `internal/worker` | Durable PostgreSQL job queue and worker pool (leases, retries, heartbeats, dedupe) |
| `internal/management` | Operator REST API and embedded console |
| `internal/observability` | Structured logs and Prometheus metrics |
| `internal/config` | Environment configuration and validation |
| `internal/database`, `migrations` | pgx pool and embedded, versioned SQL migrations |

## Request flows

### PutObject

1. S3 gateway authenticates the SigV4 request (header or presigned), resolves
   the access key in PostgreSQL, decrypts its secret in memory, and verifies
   the signature. Streaming payloads (`aws-chunked`) are decoded and their
   chunk signatures / trailing checksums validated while the body is read.
2. Bucket existence and tenant ownership are checked. Upload pause setting is
   checked.
3. Storage core reserves a new object row with generation
   `max(generation)+1` and prepared encryption metadata (encrypted DEK or
   `enabled:false`).
4. The body streams through `chunking.Read` with a bounded buffer
   (`STORAGE_CHUNK_SIZE_BYTES`). For each chunk:
   - plaintext SHA-256 and object-wide MD5/SHA-256 are computed,
   - the chunk is encrypted when enabled with a unique random nonce and
     location-bound AAD,
   - the sealed bytes are written to a bounded staging file
     (`STORAGE_STAGING_DIR`, tracked against `STORAGE_STAGING_MAX_BYTES` and
     limited by a concurrency semaphore),
   - the backend receives the chunk with a deterministic idempotency key,
   - retries reuse the same key (Telegram: deterministic `random_id`) to avoid
     duplicate documents,
   - the chunk manifest row is persisted with backend channel/message reference,
     checksum, sizes, nonce, and AAD.
5. The backend verifies the document exists and has the expected stored size
   before returning; filesystem uses atomic temp-file + rename; Telegram fetches
   the message back via `channels.getMessages`.
6. Object state transitions `INITIATED → RECEIVING → UPLOADING → VERIFYING →
   COMMITTING`. The commit transaction takes a per-key advisory lock, supersedes
   the previous live generation (`AVAILABLE`/`DEGRADED` → `SUPERSEDED`), marks
   the new generation `AVAILABLE`, and enqueues a `delete_object` cleanup job
   for the superseded generation.
7. Failed or aborted uploads mark the new generation `FAILED`/`ABORTED`,
   enqueue cleanup, and never disturb the previously available generation.

### GetObject / HeadObject

1. Resolve bucket ownership and the live (`AVAILABLE`) object generation.
2. Evaluate conditional headers (`If-Match`, `If-Unmodified-Since`,
   `If-None-Match`, `If-Modified-Since`) and parse a single byte range.
3. Only chunks intersecting the requested byte range are fetched. Each chunk's
   stored bytes are fetched in full, decrypted if needed, verified against its
   SHA-256 checksum, and only the intersecting slice is written to the client.
4. Response headers are committed lazily on the first byte so initial chunk
   errors can still return an S3 XML error; errors after streaming begins abort
   the HTTP connection so clients observe a truncated transfer.
5. Bounded memory: at most one chunk (plus staging) per concurrent upload; at
   most one chunk per active download. No complete object is buffered in RAM.

### Download checksum/encryption ordering

- Chunk checksum is stored for **plaintext**.
- Encrypted chunks authenticate via GCM tag and AAD before plaintext checksum
  verification.
- Stored sizes are checked before decryption.
- A mismatch marks the object `DEGRADED` during reconciliation; normal
  downloads return an internal error/abort rather than serving corrupt bytes.

### Multipart upload

The three transfer layers stay independent:

1. **S3 multipart parts** (`upload_parts`, chosen by client part numbers).
2. **Application chunks** (`upload_part_chunks`, bounded by
   `STORAGE_CHUNK_SIZE_BYTES`, one Telegram document each).
3. **MTProto upload parts** (internal to `gotd`, temporary staging that is
   finalized into a document message by the Telegram adapter).

`CreateMultipartUpload` creates a session with one DEK (encrypted or plaintext
metadata). `UploadPart` streams/chunks/encrypts the part, uploads chunks, and
records part + chunk rows transactionally; re-uploading a part replaces rows
and enqueues cleanup of the old chunks. `CompleteMultipartUpload` validates
part order, ETags, minimum non-final part size, and total size, then in one
transaction re-links the selected part chunks into an object manifest
(generation bump, supersede old live object, delete part rows, enqueue cleanup
for superseded/unselected chunks). It never re-uploads chunk bytes. Encryption
AAD is bound to the original part coordinates and persisted per chunk so
reassembly does not invalidate authentication.

`AbortMultipartUpload` marks a session `ABORTED` and enqueues
`cleanup_upload_session`. A periodic sweep expires stale sessions
(`MULTIPART_UPLOAD_TTL`).

### CopyObject

Implemented as a bounded streaming read/rewrite through the storage core
(pipe with backpressure). This re-encrypts under a new object DEK/key when
encryption is enabled and preserves user metadata/content type by default
(`x-amz-metadata-directive: COPY`) or replaces them (`REPLACE`).

## Data model highlights

Migrations live in `migrations/` and are applied by `tg-s3-migrate`.

- `users`, `access_keys` — application identity and encrypted S3 credentials.
- `telegram_accounts` — account metadata; phone and MTProto session blobs are
  AES-256-GCM encrypted with account-bound AAD and never returned by APIs.
- `storage_channels` — pluggable channel registry (`backend`, `backend_ref`,
  optional account ref, backend metadata such as Telegram channel access hash,
  health status). Not tied to one backend type.
- `buckets` — soft-deleted on DeleteBucket; globally unique active names.
- `bucket_storage_bindings` — bucket ↔ channel mapping (lazily provisioned
  under a PostgreSQL advisory lock; protected against duplicate channels across
  processes).
- `objects` — generations per `(bucket, key)`; a partial unique index allows at
  most one live (`AVAILABLE`/`DEGRADED`) generation. Stores size, ETag,
  checksum algorithm/digest, JSONB encryption metadata, user metadata, lifecycle
  status, last error.
- `object_chunks` — ordered chunks with byte offsets, plaintext/stored sizes,
  plaintext SHA-256, channel reference, backend object reference, optional
  Telegram message ID, per-chunk nonce/AAD.
- `upload_sessions`, `upload_parts`, `upload_part_chunks` — multipart state
  and staging manifests.
- `jobs` — durable jobs with dedupe index on active jobs, lease timestamps,
  attempt counters, backoff scheduling, and dead-letter (`failed`) state.
- `audit_events` — administrative/security audit trail.
- `system_settings` — JSONB settings such as `uploads_paused`.

### Object lifecycle

```text
INITIATED → RECEIVING → UPLOADING → VERIFYING → COMMITTING → AVAILABLE
                 │           │          │            │
                 │           └─ retry → RETRYING → UPLOADING
                 └───────────────► FAILED / ABORTED      (cleanup job)
AVAILABLE / DEGRADED ── overwrite ──► SUPERSEDED ──► DELETED (cleanup job)
AVAILABLE / DEGRADED ── delete ─────► DELETING ────► DELETED (cleanup job)
AVAILABLE ↔ DEGRADED  (reconciliation verify/recover; degraded objects are hidden from S3)
```

Only `AVAILABLE` objects are listed or downloadable through S3.

## Encryption metadata and checksums

- Encryption metadata on each object/session records format version, `enabled`,
  `algorithm`, `kek_id`, wrapped DEK, and wrap nonce. See
  [security.md](security.md).
- ETag behavior:
  - simple upload: MD5 of the complete plaintext, hex without quotes in DB;
  - multipart: `md5(concat(binary_part_md5s))-<partCount>`.
- Internal integrity checksum:
  - simple upload: `checksum_algorithm = "sha256"`, digest of the whole
    plaintext stream;
  - multipart: `checksum_algorithm = "sha256-chunked"`, digest of the
    concatenated 32-byte raw chunk checksums in manifest order. Every chunk
    also has its own plaintext SHA-256. This gives deterministic whole-manifest
    integrity without re-reading all data during completion; reconciliation
    verifies both chunk and manifest digests.

## Manifest

Every live object has an authoritative manifest in PostgreSQL. The export
format (`internal/storage/manifest`, version `1`) is JSONL and records:

- manifest version, export timestamp, object/bucket IDs and key, generation,
- size, content type, ETag, checksum algorithm/digest, status,
- encryption metadata (including wrapped DEK — not a plaintext key),
- user metadata,
- ordered chunks: index, offsets, plaintext/stored sizes, chunk checksum,
  backend name, channel ref/account/metadata, backend object ref (Telegram
  message ID), optional `telegram_message_id`, nonce, and AAD.

Exports contain no access keys, session strings, or encryption master keys.
See [backups-and-recovery.md](backups-and-recovery.md).

## Background jobs

PostgreSQL-backed queue with `FOR UPDATE SKIP LOCKED` claims, advisory-free
row-level locking, lease expiry reclaim, attempt counters, retry backoff, and
heartbeat lease extension for long jobs. Implemented job types:

| Job type | Purpose |
| --- | --- |
| `delete_object` | Delete backend documents/chunks of superseded, failed, aborted, or deleting objects; marks `DELETED` |
| `delete_chunk_refs` | Delete specific chunk locators (replaced parts, superseded/unselected multipart parts, failed partial uploads) |
| `cleanup_upload_session` | Delete part chunks and rows for aborted/expired multipart sessions |
| `expire_upload_sessions` | Periodic sweep marking expired active sessions and enqueueing cleanup |
| `verify_object` | Full backend retrieval + decryption + checksum verification; marks `DEGRADED` or recovers to `AVAILABLE` |
| `reconcile_bucket` | Enqueues `verify_object` jobs for every live object in a bucket |
| `check_channel` | Verifies a storage channel exists and is accessible; updates channel health |

Periodic maintenance is scheduled by the worker: expiration sweep and
configurable reconciliation interval. Upload retries happen synchronously in
the request path with deterministic idempotency keys; there is no separate
"retry upload" job because PutObject/UploadPart acknowledge success only after
backend verification and manifest persistence.

## Deployment path

The single-node deployment runs `postgres`, a one-shot `migrate`, `server`
(S3 + management), and `worker`. Package boundaries and the database-centric
state model allow splitting S3 gateway, management API, worker pool, and
backend adapter processes later. Internal service authentication for a
distributed deployment is intentionally out of scope for this preview.
