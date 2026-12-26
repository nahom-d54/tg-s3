# Backups and Recovery

tg-s3 stores metadata in PostgreSQL, object chunks in the configured storage
backend (Telegram private channels or a filesystem directory), and encryption
keys only in environment configuration. A complete recoverable backup needs:

1. **PostgreSQL metadata** (objects, chunks, manifests, upload sessions, users,
   access keys encrypted, Telegram sessions encrypted, jobs, channels, audit).
2. **Exported object manifests** (versioned JSONL, independent of a live
   database).
3. **Encryption keys** stored separately and securely:
   - `STORAGE_ENCRYPTION_KEY`,
   - `STORAGE_ENCRYPTION_PREVIOUS_KEYS` (if any),
   - `SECRETS_ENCRYPTION_KEY` (or the `STORAGE_ENCRYPTION_KEY` it was derived
     from),
   - `TELEGRAM_API_ID` / `TELEGRAM_API_HASH` (not secrets alone, but needed for
     re-login if a session must be recreated).

PostgreSQL already contains wrapped DEKs, encrypted S3 secret keys, and
encrypted Telegram sessions. Without the corresponding environment keys, a
database backup cannot decrypt object chunks, S3 secrets, or Telegram sessions.

If `STORAGE_BACKEND=filesystem`, also back up the `objects` volume
(`STORAGE_FILESYSTEM_DIR`) together with the database; its consistency with
metadata matters for point-in-time restoration. For Telegram, the channels
hold the chunks; you still need the database + keys to locate, decrypt, and
verify them.

> **Key loss warning:** losing the KEK for encrypted objects makes those
> objects permanently unrecoverable. There is no backdoor or recovery service.
> Test key restoration as part of your backup drill.

## Automated backup script (Docker Compose)

```bash
./scripts/backup-postgres.sh [backup-dir]
```

The script (run from the repository root with the Compose stack running):

- runs `pg_dump --format=custom` inside the `postgres` service into
  `<backup-dir>/postgres-<timestamp>.dump`,
- exports all live object manifests via
  `tg-s3-manifest-export` into `<backup-dir>/manifests-<timestamp>.jsonl`,
- writes SHA-256 checksums.

Default directory is `backups/` (ignored by `.gitignore`/Docker build context).
The script does **not** back up encryption keys or `.env`.

For production-grade PostgreSQL protection, also configure continuous WAL
archiving / physical backups and point-in-time recovery through your PostgreSQL
provider or `pgBackRest`/`wal-g`. Logical dumps capture schema/data at a point
in time but not WAL/PITR.

## Manifest export format

- Versioned JSON Lines (`manifest_version: 1`), one object per line.
- Accessible from the management API:
  `GET /api/v1/manifests?bucket=<optional>` with the admin bearer token.
- CLI:
  `tg-s3-manifest-export [--bucket name] [--out file.jsonl]`
  (requires `DATABASE_URL`; prints to stdout by default).
- Includes object identifiers, generation, size, content type, ETag, checksum
  algorithm/digest, status, encryption metadata (including wrapped DEK), user
  metadata, and ordered chunks with backend/channel references (Telegram
  message ID), sizes, checksums, nonces, and AAD.
- Excludes credentials, session blobs, and master keys.

The manifest is a recovery mapping; it is not a substitute for the database
during normal operation. Operators can use it to reconstruct/verify mappings
independently, or to audit which Telegram channel/message IDs belong to an
object.

## Restore procedure (Docker Compose)

1. Keep `.env` with the **original** encryption keys and database credentials
   available (a fresh stack must use the same `SECRETS_ENCRYPTION_KEY` and
   matching `STORAGE_ENCRYPTION_KEY`/previous keys to read restored data).
   If you change PostgreSQL user/database names, update both `.env` and the
   restore command.
2. Stop server and worker so no writes occur during restore:
   `docker compose stop server worker`.
3. Restore the dump:

   ```bash
   ./scripts/restore-postgres.sh backups/postgres-<timestamp>.dump
   # or manually:
   docker compose up -d --wait postgres
   docker compose exec -T postgres pg_restore \
     -U "${POSTGRES_USER:-tgs3}" -d "${POSTGRES_DB:-tgs3}" \
     --clean --if-exists --no-owner < backups/postgres-<timestamp>.dump
   ```

4. Apply any newer migrations if the backup predates the current schema:
   `docker compose run --rm --no-deps -T worker /usr/local/bin/tg-s3-migrate up`.
5. Start `server` and `worker`: `docker compose up -d server worker`.
6. Verify:
   - check `/readyz` and the console/API status (`storage_encryption.enabled`,
     backend, channels, objects),
   - run reconciliation (`POST /api/v1/reconcile` with `{}` or via console) and
     inspect placement of `verify_object`/`check_channel` jobs,
   - download sample objects through S3 and compare SHA-256/contents,
   - inspect audit events and job failures.
7. Update the exported manifests after recovery if needed.

### Restoring Telegram sessions and access keys

- Restored S3 access keys keep working **only** if the same
  `SECRETS_ENCRYPTION_KEY` (or the `STORAGE_ENCRYPTION_KEY` used as fallback)
  is configured; otherwise key decryption fails and requests are denied. You
  can still create new users/access keys as admin.
- Restored Telegram sessions decrypt with the same secrets key. If a session
  was revoked or is unauthorized, use **Reconnect**; if that fails, **Revoke**
  the account and run the login flow again. Telegram session material should be
  treated as highly sensitive, just like passwords.
- Existing channel IDs/access hashes are stored in `storage_channels` metadata;
  if a Telegram account changes, channel access may require re-login or an
  updated access hash. Reconciliation checks channel accessibility and reports
  mismatches.

### Reconstructing an object without a live database

The manifest export contains all references needed by an operator with backend
access: for each chunk, Telegram channel ID/account metadata/access hash,
message ID, stored size, nonce/AAD, plaintext checksum, and the object's
wrapped DEK + KEK ID. Combined with the offline KEK, a recovery tool can fetch
messages, unwrap the DEK, decrypt chunks, and verify SHA-256. tg-s3 does not
ship an automated offline reconstruction CLI yet; the manifest is the
documented, versioned format intended for that procedure and for independent
verification. Database restore is the supported first-line recovery.

## Key rotation drill

To rotate the object-encryption key without downtime:

1. Generate a new key (`tg-s3-keygen`).
2. Set `STORAGE_ENCRYPTION_PREVIOUS_KEYS=<old key>` and
   `STORAGE_ENCRYPTION_KEY=<new key>`.
3. Restart `server` and `worker`.
4. Confirm new uploads record the new `kek_id` in their manifests; existing
   objects still verify/download using the previous key entry.
5. Keep old keys in `STORAGE_ENCRYPTION_PREVIOUS_KEYS` until all objects
   created with them are no longer needed (or re-upload/re-encrypt them).

Rotating `SECRETS_ENCRYPTION_KEY` currently requires re-creating access keys and
re-authenticating Telegram accounts because those ciphertexts are bound to the
derived secrets key; plan that rotation during a maintenance window.

## Recovery test checklist

Run this periodically in a staging stack:

- [ ] Back up with `scripts/backup-postgres.sh`; verify SHA-256 sums.
- [ ] Store `.env`/keys separately, then restore from backup into a fresh
      PostgreSQL instance and fresh Compose stack with the same keys.
- [ ] Confirm access keys authenticate and Telegram accounts reconnect.
- [ ] Confirm restored `AVAILABLE` objects download with matching bytes/SHA-256.
- [ ] Run full reconciliation and confirm healthy objects stay `AVAILABLE`.
- [ ] Simulate key loss for a copy of the stack and confirm errors/degradation
      are explicit rather than silently serving bad data.
- [ ] Test backup/restore timing against the size of your metadata.
