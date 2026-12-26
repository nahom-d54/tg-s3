# AGENTS.md — Instructions for AI Coding Agents

This repository is **tg-s3**, an experimental self-hosted S3-compatible object
storage system written in Go with PostgreSQL metadata, a pluggable storage
backend (Telegram MTProto via `gotd/td` and filesystem), and **optional**
application-level AES-256-GCM encryption.

These instructions apply to any AI coding agent (or human) working in this
repository. Follow them strictly; they are not optional style suggestions.

## Read before changing anything

1. `README.md`
2. `docs/architecture.md`
3. `docs/security.md` (especially optional encryption semantics)
4. `docs/s3-compatibility.md` if touching S3 behavior
5. `docs/telegram-backend.md` if touching the Telegram adapter
6. `docs/operations.md`, `docs/backups-and-recovery.md`, `docs/development.md`
7. `CONTRIBUTING.md`

## Repository rules (non-negotiable)

1. **Do not take shortcuts.** Implement behavior properly, with tests and
   documentation. Do not stub features silently, claim unsupported S3 features
   work, or weaken validation to make tests pass. Never claim real Telegram
   integration was tested without actual credentials/evidence.
2. **Keep changes focused and consistent.** Match surrounding naming, package
   structure, error style, test style, and SQL conventions. Do not reformat
   unrelated code or remove user work.
3. **Never commit secrets or sensitive data.** No `.env`, encryption keys,
   Telegram API hashes/session strings/login codes/passwords, access key
   secrets, database dumps, presigned URLs with real signatures, or tokens in
   code, tests, fixtures, logs, or git history. Tests must use synthetic
   credentials.
4. **Never log or return secrets.** Access key secrets, Telegram session
   material/phone numbers/API hash/codes/passwords, encryption master keys,
   presigned URL signatures, and object contents must not appear in logs,
   errors, audit metadata, or list APIs.
5. **Preserve optional encryption semantics.**
   - `STORAGE_ENCRYPTION_ENABLED=true|false` controls only whether **new**
     objects/upload sessions are encrypted.
   - Encryption is recorded per object/session (`enabled` metadata). Reads must
     follow persisted metadata, not the current config flag.
   - Disabled mode stores plaintext chunks with no nonce/AAD; legacy encrypted
     objects remain readable whenever a matching KEK is configured (current or
     `STORAGE_ENCRYPTION_PREVIOUS_KEYS`). Missing keys must produce explicit
     errors and degraded status, never corrupt output.
   - Secrets encryption (S3 secret keys, Telegram sessions/phones) is always
     on and independent of object-data encryption.
   - Master keys never enter PostgreSQL, Telegram, logs, or manifests; wrapped
     DEKs/KEK IDs/nonces/AAD may be persisted/exported as documented.
6. **Respect architecture boundaries.**
   - `internal/s3` = S3 wire behavior only; it must not depend on Telegram.
   - `internal/storage/core` = lifecycle, generations, chunking, checksums,
     manifests, multipart, cleanup, reconciliation; no S3 HTTP types or
     Telegram-specific types.
   - `internal/storage/backend.Backend` is the pluggable adapter contract.
   - `internal/storage/encryption` owns envelope encryption.
   - `internal/management` = operator API/console; `internal/jobs` =
     PostgreSQL queue; `internal/worker` = worker pool.
7. **Data safety invariants.**
   - Only `AVAILABLE` objects are listed/downloadable through S3.
   - Failed overwrites/aborts/deletions must never damage the previously
     available generation; cleanup happens through jobs.
   - Never serve unverified bytes: verify stored size, decrypt/authenticate,
     and verify plaintext SHA-256 per chunk.
   - Keep memory bounded to `STORAGE_CHUNK_SIZE_BYTES`; respect staging
     budget and concurrency semaphore; respect context cancellation.
   - Object chunks are one finalized backend document each; do not conflate S3
     multipart parts, application chunks, and MTProto upload parts.
8. **Database changes.** Add a new migration `migrations/NNNN_name.sql` with an
   up section and `-- +migrate Down` section. Never edit an already-applied
   migration. Use constraints, transactions, explicit state checks, and update
   integration tests. Run migrations in tests via `database.MigrateUp`.
9. **S3 compatibility.** Do not claim unsupported features; update
   `docs/s3-compatibility.md` when behavior changes. Preserve SigV4
   canonicalization (path escaping, query sorting/encoding, header whitespace)
   and verify S3-facing changes with the AWS SDK for Go v2 tests.
10. **Telegram rules.** Never return/log session material, API hashes, phone
    numbers, login codes, or 2FA passwords. Do not hardcode universal Telegram
    file limits; keep chunk sizes configurable and validate against current
    Telegram behavior. Do not add account rotation or flood-wait evasion.
    Account/user identity separation is mandatory.
11. **Testing rules.** Unit tests are self-contained. PostgreSQL integration
    tests must skip when `TEST_DATABASE_URL` is unset and must acquire
    `testutil.AcquireDBLock`/`AcquireDBLockForTest` before truncating shared
    tables (locking order with `defer pool.Close()` matters: release lock before
    closing pool). Never call real Telegram/network services in tests. Cover
    success and failure paths (including rollback/cleanup on errors).
12. **Git hygiene.** Use focused commits with Conventional Commit style
    (`feat(scope):`, `fix(scope):`, `test(scope):`, `docs:`, `chore:`, `ci:`).
    Never rewrite/delete user commits or force-push. Never bypass hooks unless
    explicitly instructed.
13. **Release discipline.** Do not invent version numbers or tag releases
    unless asked to prepare a release. The tag-triggered release workflow
    requires a matching `CHANGELOG.md` section and green tests.

## Mandatory changelog update after successful implementation

**After completing any successful implementation change, update
`CHANGELOG.md` under `## [Unreleased]` before declaring the task done.**

This is required for any change that affects:

- S3 API behavior, compatibility, errors, XML, headers, or client access;
- storage core behavior, object states, chunking, manifests, checksums,
  cleanup, reconciliation, or encryption modes;
- configuration variables, defaults, validation, or startup behavior;
- database schema/migrations, jobs, worker behavior, or management API/UI;
- dependencies, build/release workflows, Docker/Compose, or scripts;
- security, audit events, logging, metrics, or credential handling;
- documented operational procedures or user-facing behavior.

Use [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) categories:
`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`. Write concise,
user-focused entries describing what changed and any migration/config impact
(e.g. "Added optional object encryption toggle `STORAGE_ENCRYPTION_ENABLED`").
Do not move `Unreleased` entries into a version section unless you are
explicitly performing a release; reserve that for the release process in
`CONTRIBUTING.md`. Include the `CHANGELOG.md` update in the same commit/PR as
the implementation change.

If a change is purely non-behavioral housekeeping (typo-only docs, comment-only
edits), a changelog entry is optional; when in doubt, add it.

## Definition of done checklist

- [ ] Implementation is complete, focused, and consistent with docs/design.
- [ ] Tests added/updated for new behavior and failure paths.
- [ ] `gofmt -w .` clean (`gofmt -l .` prints nothing).
- [ ] `go vet ./...` passes.
- [ ] `go test ./...` passes; if PostgreSQL is available,
      `TEST_DATABASE_URL=... go test -count=1 ./...` passes too.
- [ ] `CHANGELOG.md` updated under `## [Unreleased]` (see above).
- [ ] Relevant docs/README/`.env.example`/compatibility matrix updated.
- [ ] Security checklist reviewed: no secrets, no sensitive logs, auth/AAD/
      ownership/encryption invariants preserved.
- [ ] No secrets/build artifacts/untracked junk left in the working tree.
- [ ] Commits are focused with clear Conventional Commit messages.
- [ ] Final report states exactly what was verified and any limitations
      (especially anything requiring real Telegram credentials/live clients).

## Useful commands

```bash
gofmt -w .
gofmt -l .
go vet ./...
go build ./...
go test ./...
TEST_DATABASE_URL='postgres://tgs3:tgs3@localhost:5432/tgs3?sslmode=disable' \
  go test -count=1 ./...

go run ./cmd/migrate up|down [steps|all]|status
go run ./cmd/keygen
go run ./cmd/server
go run ./cmd/worker
docker compose config --quiet
docker build --build-arg VERSION=dev -t tg-s3:dev .
```

## Release workflow summary

Tag push `vX.Y.Z` triggers `.github/workflows/release.yml`: it runs vet + unit
and PostgreSQL integration tests, validates the tag and extracts the matching
`CHANGELOG.md` section as release notes, builds cross-platform archives and
`SHA256SUMS`, creates/updates a GitHub Release, and pushes a multi-arch image to
GHCR. Before tagging, promote `## [Unreleased]` to
`## [X.Y.Z] - YYYY-MM-DD` and add a fresh empty `## [Unreleased]` section (see
`CONTRIBUTING.md` → Releasing).
