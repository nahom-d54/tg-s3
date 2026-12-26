# Security and Optional Encryption

This document describes tg-s3's security model, the optional application-level
object encryption feature, key management, and operational caveats.

## Threat model summary

- **Telegram private channels are not an end-to-end encrypted storage system
  for this application.** Channel membership restricts access, but Telegram
  (and anyone with channel access) can see the documents. When encryption is
  enabled, tg-s3 encrypts chunk plaintext before upload, so Telegram sees only
  authenticated ciphertext. When encryption is disabled, Telegram stores chunk
  bytes as-is.
- **PostgreSQL is sensitive.** It holds object metadata, wrapped DEKs (encrypted
  data keys), encrypted S3 secret keys, encrypted Telegram sessions, and account
  phone numbers. Database dumps alone are not sufficient to use access keys or
  Telegram sessions without the secrets key.
- **The KEK and secrets key are outside the database** (provided via environment
  variables). Losing them makes encrypted objects, Telegram sessions, or S3
  secret keys unrecoverable. Protect them accordingly.

## Optional application-level encryption

Object data encryption is intentionally optional and controlled by:

```dotenv
STORAGE_ENCRYPTION_ENABLED=true          # or false to disable
STORAGE_ENCRYPTION_ALGORITHM=AES-256-GCM # only supported algorithm
STORAGE_ENCRYPTION_KEY=<base64 32 bytes>
STORAGE_ENCRYPTION_PREVIOUS_KEYS=        # optional comma-separated old keys
```

Generate keys with `tg-s3-keygen` (`go run ./cmd/keygen`). A key must be base64
of exactly 32 random bytes. The configuration is validated at startup:

- `STORAGE_ENCRYPTION_ENABLED=true` requires a valid 32-byte
  `STORAGE_ENCRYPTION_KEY` and `AES-256-GCM`; an invalid/missing key or an
  unsupported algorithm fails startup with an explicit error.
- `STORAGE_ENCRYPTION_ALGORITHM` defaults to `AES-256-GCM`; any other value is
  rejected.
- `STORAGE_ENCRYPTION_ENABLED=false` disables encryption for **new** objects.
  `STORAGE_ENCRYPTION_KEY` may be omitted. If it is present it is still loaded
  for decrypting existing encrypted objects and can satisfy the secrets-key
  fallback.
- When the server starts with encryption disabled it logs an explicit warning
  that new object contents will be stored unencrypted.

### Design

- **Envelope encryption**: every object (or multipart upload session) gets a
  fresh random 32-byte data encryption key (DEK). The DEK is wrapped with the
  current KEK using AES-256-GCM; the wrapped DEK and wrap nonce are stored in
  the object's/public manifest encryption metadata. Master keys are never sent
  to Telegram or stored in PostgreSQL.
- **Per-chunk AEAD**: each application chunk is encrypted with the object DEK
  using AES-256-GCM and a fresh random 96-bit nonce. The nonce is stored with
  the chunk.
- **Domain separation**: the wrapping key is derived from the KEK using
  HKDF-SHA256 with info `tg-s3:kek-wrap:v1`. The `kek_id` stored in metadata is
  the first 8 bytes (hex) of `SHA-256("tg-s3:kek-id:v1:" || raw_key)`, letting
  the keyring select the right key during rotation without exposing key bytes.
- **Additional authenticated data (AAD)**:
  - single uploads: `tg-s3:chunk:v1:<object_id>:<chunk_index>`,
  - multipart parts: `tg-s3:part:v1:<upload_session_id>:<part_number>:<local_chunk_index>`.
  AAD is persisted per chunk in the manifest so reassembled multipart chunks
  still authenticate against their original upload coordinates. Moving a
  ciphertext between chunk slots/objects fails GCM authentication.
  Multipart completion keeps the session's DEK and wrapped-key metadata.
- **Metadata format** (JSONB in PostgreSQL, exported in manifests):

  ```json
  {
    "version": 1,
    "enabled": true,
    "algorithm": "AES-256-GCM",
    "kek_id": "1a2b3c4d5e6f7a8b",
    "wrapped_dek": "<base64 ciphertext>",
    "wrap_nonce": "<base64 12-byte nonce>"
  }
  ```

  When disabled: `{"version":1,"enabled":false}`. Plaintext chunks store no
  nonce/AAD. Encryption metadata is non-secret key-wrapping metadata; the DEK
  remains encrypted.

### Mode transitions and mixed objects

Encryption mode is recorded **per object**, not inferred from current config:

| Object created | Current config | Read behavior |
| --- | --- | --- |
| Encrypted | enabled, same key (or matching `kek_id` in current/previous keys) | decrypts normally |
| Encrypted | disabled, matching key still configured | decrypts normally (legacy readable) |
| Encrypted | disabled (or enabled), key missing/wrong | fails with key-unavailable error; reconciliation marks `DEGRADED` |
| Plaintext | enabled | served as plaintext (no decryption attempted) |
| Plaintext | disabled | served as plaintext |

Thus operators can turn encryption on or off without rewriting data. Turning
it off does not expose existing encrypted content as long as the key is kept.
Removing the key while encrypted objects exist makes those objects unreadable.

### Key rotation

1. Generate a new 32-byte key.
2. Move the old key into `STORAGE_ENCRYPTION_PREVIOUS_KEYS` and set the new key
   as `STORAGE_ENCRYPTION_KEY`.
3. Restart server and worker. New objects use the new `kek_id`; old objects
   still unwrap using the previous key entry.
4. Keep previous keys until all old objects have been rewritten/recrypted or
   you accept indefinite retention of old keys. There is no bulk re-encryption
   tool in this preview.

### Key loss

There is no recovery path without the KEK that wrapped an object's DEK. Keep
multiple offline backups of `STORAGE_ENCRYPTION_KEY`,
`STORAGE_ENCRYPTION_PREVIOUS_KEYS`, `SECRETS_ENCRYPTION_KEY`, and the database
credentials in a secrets manager or encrypted offline storage. Do not store
them in the same location as PostgreSQL backups.

## Secrets at rest (always on)

Independently of object-data encryption, tg-s3 protects credentials:

- `SECRETS_ENCRYPTION_KEY` (base64 32 bytes) derives an AES-256-GCM key via
  HKDF-SHA256 (`tg-s3:secrets:v1`). If `SECRETS_ENCRYPTION_KEY` is unset but
  `STORAGE_ENCRYPTION_KEY` is set, the latter is used as the master for derived
  secrets keys (so flipping `STORAGE_ENCRYPTION_ENABLED=false` in the sample
  `.env`, where both keys are set, requires no other change). At least one of
  these keys is required when starting server/worker.
- **S3 secret access keys**: stored encrypted with `SecretBox` (versioned
  AES-256-GCM ciphertext: version byte, 12-byte random nonce, ciphertext+tag)
  and AAD `access-key:<access_key_id>`. Secrets are returned exactly once at
  creation and are never logged or listed again. Key IDs are random
  `TGS3` + 16 base32-ish uppercase alphanumeric characters; secrets are 30
  random bytes base64url-encoded.
- **Telegram MTProto sessions**: encrypted with AAD
  `telegram-session:<account_id>`; phone numbers are encrypted with AAD
  `telegram-phone:<account_id>`. Session blobs are loaded/stored only inside the
  Telegram adapter's session storage implementation. Moving a session ciphertext
  to another account record fails authentication. Session strings, API hashes,
  login codes, and 2FA passwords are never returned by list APIs or logged.
- **Presigned URLs** contain signature secrets in query parameters; they are
  not logged (S3 request logging records only method/path/status/bytes/duration).
  The management API does not audit or log the generated URL itself, only
  method/bucket/key/access key id/expiry.

## Authorization model

- Management API: single administrator bearer token
  (`MANAGEMENT_ADMIN_TOKEN`), compared in constant time. Serve management over
  TLS or a trusted network.
- S3 API: every request authenticated with SigV4 using an active access key
  belonging to an active user. Bucket ownership is checked on every bucket and
  object operation; cross-tenant access returns `AccessDenied` (and bucket
  existence is not leaked to other tenants).
- Revoking an access key or disabling a user takes effect on the next request.
- Access key secrets must be recoverable to verify SigV4; they are therefore
  encrypted rather than hashed (hash-only verification is impossible for
  SigV4's keyed HMAC chain).

## Transport and deployment controls

- Use TLS at all client-facing endpoints. Put the gateway/management behind a
  TLS-terminating reverse proxy (Caddy, Traefik, nginx) or terminate TLS in
  front of Compose. The default Compose ports are plain HTTP for local use.
  Presigned URLs and S3 secret keys must not travel over plaintext on untrusted
  networks. Some AWS SDK checksum features (unseekable streaming trailers)
  require HTTPS with real clients — use TLS in production.
- Run containers as the provided non-root user (UID 10001); persist only
  PostgreSQL data and staging/object volumes.
- Restrict database network access and use least-privilege credentials in
  production; restrict `DATABASE_URL` and management token to the app container.
- Do not commit `.env`, keys, session files, or database backups to version
  control.
- No secrets, object contents, session strings, login codes, 2FA passwords, or
  presigned signatures are logged by tg-s3.

## Audit events

Audit events are recorded for security-sensitive and administrative actions:
user creation/status changes, access key creation/revocation, bucket
creation/deletion, object deletion, Telegram login starts/completions/cancel,
account connect/disconnect/reconnect/revoke/health checks, upload pause/resume,
reconciliation requests, manifest exports, presign creation, job retry/cancel,
and object degradation/recovery from reconciliation. Data-plane `PutObject` and
ordinary `GetObject` requests are not audit-logged to avoid unbounded event
volume; structured request logs (metadata only) are emitted instead.

## Platform caveats

- Telegram MTProto terms, account restrictions, and API changes are platform
  risks documented in [telegram-backend.md](telegram-backend.md).
- Deleting data from tg-s3 enqueues Telegram message deletion; Telegram may
  retain deleted messages in backups/caches outside tg-s3's control.
- Encryption protects chunk contents, not metadata such as object keys, sizes,
  user metadata, or channel titles (which include bucket names/short IDs).
- Pausing uploads is not a security boundary by itself; revoke keys or stop the
  server for hard incident response.
