# Telegram Backend

The initial physical storage backend uses Telegram **MTProto user-account
sessions** through private broadcast channels. It does **not** use the Bot API.
The S3 client never learns channel IDs, message IDs, file references, sessions,
or chunk layout.

## MTProto library

[tg-s3 uses `github.com/gotd/td`](https://github.com/gotd/td) (pinned in
`go.mod`). It provides generated MTProto/TL types for the full API, a client
lifecycle with reconnect/retry behavior, file uploader and downloader helpers
with file-reference refresh, and interactive auth session helpers. Re-check the
library and Telegram API behavior when upgrading; Telegram changes limits and
API details over time.

## Setup

1. Obtain your own `api_id` and `api_hash` from
   <https://my.telegram.org> → API development tools.
2. Decide which dedicated Telegram user account will operate storage. **The
   self-hosting administrator supplies and controls this account. Application
   users do not authorize Telegram with their Telegram login.** A user signing
   into the application with Telegram would not authorize the backend to use
   that user's account — keep the two identity systems separate.
3. Set `STORAGE_BACKEND=telegram`, `TELEGRAM_API_ID`, and `TELEGRAM_API_HASH`.
4. Start server and worker (Compose starts migrations first).
5. Authorize an account via the management console (<http://localhost:9001>) or
   REST API:

   ```bash
   curl -sS -X POST http://localhost:9001/api/v1/telegram/login/start \
     -H "Authorization: Bearer $MANAGEMENT_ADMIN_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"label":"storage-1","phone":"+15551234567"}'
   # -> {"token":"...","account_id":"...","state":"code_required"}

   curl -sS -X POST http://localhost:9001/api/v1/telegram/login/code \
     -H "Authorization: Bearer $MANAGEMENT_ADMIN_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"token":"<token>","code":"12345"}'
   # -> state "password_required" (2FA) or "connected"
   # If password_required:
   curl -sS -X POST http://localhost:9001/api/v1/telegram/login/password \
     -H "Authorization: Bearer $MANAGEMENT_ADMIN_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"token":"<token>","password":"<2FA password>"}'
   ```

   Login tokens expire after 10 minutes; pending login clients are cancelled.
   Login codes and passwords are never logged or stored. Telegram email-code
   and sign-up steps are rejected with a clear error (use an existing account;
   unsupported steps require aborting and completing them outside tg-s3).

6. Once connected, the account's MTProto session is encrypted and persisted in
   `telegram_accounts.session_encrypted`. On startup the server and worker load
   active accounts and start long-lived clients.

### Account operations

- **Health check**: `POST /api/v1/telegram/accounts/{id}/health` verifies
  connectivity and authorization.
- **Disconnect**: stops the client but retains the encrypted session.
- **Reconnect**: starts a client from the stored session.
- **Revoke**: calls Telegram `auth.logOut`, clears the session/phone ciphertext,
  and marks the account revoked. Use this before decommissioning an account.
- Account list APIs expose only non-secret metadata (label, status, username,
  Telegram user id, timestamps, last error).

## Storage layout

- **Channel per bucket**: when a bucket is first used for upload, the storage
  core lazily provisions one private broadcast channel (`channels.createChannel`
  with `broadcast=true`) and records it in `storage_channels` with backend
  `telegram`, backend ref = channel ID, account ref, and channel metadata
  containing the channel access hash and title. A bucket ↔ channel primary
  binding is recorded in `bucket_storage_bindings`. Provisioning uses a
  PostgreSQL advisory lock to avoid duplicate channels across processes.
- **One chunk = one document message**: each finalized application chunk is
  uploaded as an `inputMediaUploadedDocument` (force file, filename
  `chunk-NNNN.bin`, MIME `application/octet-stream`) and posted with
  `messages.sendMedia` to the channel. The message caption is an opaque
  `tg-s3:v1:<hash>` marker derived from the idempotency key (no secrets or
  object keys).
- **Persisted references**: manifests store storage channel ID, Telegram
  channel ID, account ref, channel access hash metadata, Telegram message ID,
  size, nonce, and AAD. `file_reference` bytes are deliberately **not** treated
  as durable locators and are re-fetched from the message on download.
- **No `file_unique_id` locator**: file unique IDs are not used for retrieval.
- **Verification after send**: after `messages.sendMedia`, the adapter fetches
  the message with `channels.getMessages`, extracts the document, and verifies
  the stored document size matches the chunk size. Only then is the chunk
  committed to the manifest.
- **Idempotent retries**: `random_id` passed to `messages.sendMedia` is derived
  deterministically from the chunk idempotency key (SHA-256 of
  object/session/part/chunk coordinates + content digest). Retries of an
  uncertain send reuse the same `random_id`, leveraging Telegram's random-ID
  deduplication instead of creating duplicate messages.
- **Deletion**: cleanup jobs call `channels.deleteMessages` for the stored
  message IDs; missing channel/message is treated as already deleted
  (idempotent).
- **Downloads**: `channels.getMessages` retrieves a fresh `Document` and file
  reference; the downloader streams with `upload.getFile`. File-reference
  expiration errors trigger `WithRefresh`, which re-fetches the message and
  retries from the same offset. Range requests align to the 512 KiB transfer
  part boundary, download a bounded superset, and slice the requested bytes.
- **Chunk sizing**: `STORAGE_CHUNK_SIZE_BYTES` (default 16 MiB) bounds each
  document and memory/staging use. Telegram limits and transfer constraints
  vary; validate the configured chunk size against current Telegram
  documentation and your account instead of assuming universal 2 GB/4 GB
  limits. MTProto low-level upload parts are internal to `gotd` and are
  temporary staging until finalized by sendMedia.

## Sessions and encryption

- MTProto session JSON is stored encrypted at rest using the application
  secrets key (AES-256-GCM, account-bound AAD). It is loaded only by the
  Telegram adapter's `session.Storage` implementation.
- The manager never returns session data, API hash, login codes, phone numbers,
  or 2FA passwords. Phone numbers are stored encrypted; list APIs show labels
  and status only.
- Keep `SECRETS_ENCRYPTION_KEY` backed up with the database; otherwise sessions
  and access key secrets cannot be decrypted after a restore. If a session
  becomes unauthorized, mark it revoked and log in again; do not attempt to
  reuse credentials from logs.

## Flood waits and retry behavior

- **File transfer RPCs** (`upload.saveFilePart`, `upload.saveBigFilePart`,
  `upload.getFile`): the `gotd` uploader/downloader handles `FLOOD_WAIT` by
  sleeping the server-requested duration and retrying, respecting context
  cancellation. The uploader also uses upload connection pools/serialization to
  avoid transport flood (`-429`) behavior.
- **tg-s3 control RPCs**: channel creation/lookup, `messages.sendMedia`,
  `channels.getMessages`, `channels.deleteMessages`, login/auth steps
  (`auth.sendCode`, `auth.signIn`, `auth.checkPassword`), self lookup, account
  status checks, and logout are wrapped by an internal
  `rpcWithFloodWait` helper. When Telegram returns `FLOOD_WAIT_<n>` or
  `FLOOD_PREMIUM_WAIT_<n>`, tg-s3 does not retry early: it waits at least the
  requested duration (gotd's waiter adds a 1-second margin), retries the same
  call afterward, logs a structured warning with `operation`, `wait_seconds`,
  and `attempt`, and stops immediately if the request/job context is cancelled
  or times out. It does not attempt account rotation or flood-wait evasion.
- **Non-flood backend failures** (connection resets, temporary RPC errors) are
  retried by the storage core with exponential backoff
  (`STORAGE_BACKEND_MAX_ATTEMPTS`, `STORAGE_BACKEND_RETRY_BASE_DELAY`) using
  deterministic idempotency keys (`random_id` for Telegram documents) so
  uncertain sends do not create duplicates.
- **Timeouts vs. wait duration**: login steps and account health/revoke checks
  run under bounded contexts (60s login steps, 15s health/revoke); long
  Telegram flood waits exceeding those contexts fail with a timeout/cancelled
  error rather than hanging forever. S3 requests are bounded by the client's
  connection cancellation and optional `S3_REQUEST_TIMEOUT`; worker jobs are
  bounded by job lease/heartbeat and process shutdown. If Telegram requests a
  wait longer than your client timeout, clients see a timeout and can retry
  later once the wait expires.
- Multiple server/worker processes sharing the same Telegram account/session
  is supported for simple single-node Compose usage with limits, but sharing
  one MTProto session across many concurrent processes is not a tested scale
  pattern. Two processes (one server, one worker) each start a client from the
  stored session; if Telegram conflicts arise, prefer running cleanup/verify
  workloads with a single active process or split accounts later.

## Concurrency and limits

- `TELEGRAM_MAX_CONCURRENT_TRANSFERS` bounds concurrent Telegram adapter
  operations (uploads, downloads, deletes, channel provisioning) across the
  process.
- Non-flood transient chunk upload failures are retried by the core with the
  same deterministic idempotency key; retry attempts are logged without
  sensitive data.
- Multiple server/worker processes sharing the same Telegram account/session
  is supported for simple single-node Compose usage with limits, but sharing
  one MTProto session across many concurrent processes is not a tested scale
  pattern.

## Platform risks and terms

- Review Telegram's current API terms (<https://core.telegram.org/api/terms>)
  and general terms (<https://telegram.org/tos>) and obtain clarification for
  the intended storage use case before treating Telegram as suitable for a
  production deployment.
- Do not design account rotation to evade restrictions or flood waits.
- Telegram may restrict accounts, change APIs, limit throughput, delete
  channels/messages, or require re-authentication at any time.
- Telegram private channels are not S3-equivalent durability or availability.
  Maintain independent backups for data you cannot afford to lose.
- Orphaned-document detection (documents uploaded successfully but whose
  database row was lost before commit) is not implemented beyond idempotent
  retries, the opaque caption marker, and manifest-facing reconciliation.

## Proof-of-concept validation checklist

CI does not use real Telegram credentials. Before relying on the Telegram
backend, perform and record a real-environment proof of concept:

1. Authorize a dedicated administrator-controlled MTProto account and confirm
   the encrypted session reloads after restart.
2. Create a channel through bucket provisioning (first `PutObject`).
3. Upload an object and record its channel/message IDs in the manifest export.
4. Retrieve the object and verify the SHA-256 manifest checksum.
5. Force a stale file reference (wait/expire or test with a fresh process) and
   confirm refresh/retry succeeds.
6. Upload a multi-chunk object, interrupt an upload, and verify cleanup and
   replacement safety (previous object stays readable).
7. Delete a stored message manually in Telegram and run reconciliation from the
   management API/console; confirm the object becomes `DEGRADED` and an audit
   event is recorded.
8. Measure sustained upload/download throughput and observe flood-wait behavior
   with your account, then tune chunk size/concurrency/threads.
9. Back up PostgreSQL plus manifests plus keys and restore into a fresh stack;
   reconcile and read sample objects.
