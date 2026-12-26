# Contributing to tg-s3

Thanks for considering a contribution! tg-s3 is an experimental, self-hosted
S3-compatible object store with a pluggable storage backend (Telegram MTProto
initially) and optional application-level encryption. Contributions of code,
tests, documentation, compatibility reports, and thoughtful issue reports are
all welcome.

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
For security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of
opening a public issue.

## Ways to contribute

- Report bugs with reproducible details (use the issue template).
- Request or implement S3 compatibility improvements (update
  [docs/s3-compatibility.md](docs/s3-compatibility.md) alongside behavior
  changes).
- Add storage backend adapters implementing `internal/storage/backend.Backend`.
- Improve documentation, examples, tests, observability, or deployment tooling.
- Report compatibility results with real clients (AWS CLI, AWS SDKs, rclone,
  other S3 tools), including request/response captures with secrets redacted.
- Operate tg-s3 and share proof-of-concept Telegram backend results (see
  [docs/telegram-backend.md](docs/telegram-backend.md)).

## Development setup

Requirements: Go 1.26+, PostgreSQL 15+ (17 recommended), Docker for integration
tests/Compose, and `gofmt`/`go vet`.

```bash
git clone https://github.com/nahom-d54/tg-s3.git
cd tg-s3

# Unit tests (PostgreSQL integration tests skip automatically)
go test ./...

# PostgreSQL for integration tests (dedicated test database!)
docker run -d --name tg-s3-test-pg -p 55432:5432 \
  -e POSTGRES_USER=tgs3 -e POSTGRES_PASSWORD=tgs3 -e POSTGRES_DB=tgs3 \
  postgres:17-alpine

TEST_DATABASE_URL='postgres://tgs3:tgs3@localhost:55432/tgs3?sslmode=disable' \
  go test -count=1 ./...
```

Integration tests truncate the public schema of `TEST_DATABASE_URL` and use a
PostgreSQL advisory lock to serialize across packages. **Never point
`TEST_DATABASE_URL` at a database with data you care about.**

See [docs/development.md](docs/development.md) for repository conventions and
the test matrix, and [README.md](README.md) for running the full stack.

## Before you open a pull request

1. **Read `AGENTS.md`** and [docs/architecture.md](docs/architecture.md). The
   project guardrails are summarized there and in this guide.
2. **Keep the change focused.** Avoid unrelated formatting churn or mixed
   refactors and features.
3. **Add or update tests** for behavior changes (unit tests for pure logic;
   PostgreSQL integration tests for storage/S3/management/jobs behavior).
   S3-facing changes should be exercised through the AWS SDK for Go v2 test
   suite when applicable.
4. **Run verification locally:**
   ```bash
   gofmt -w .
   go vet ./...
   go test ./...
   # with TEST_DATABASE_URL set:
   go test -count=1 ./...
   ```
5. **Update `CHANGELOG.md`** under `## [Unreleased]` using
   [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) categories
   (`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`).
   Describe user-visible behavior, configuration changes, migrations, and
   security fixes. This is required for any change affecting behavior,
   configuration, dependencies, deployment, documentation contracts, or
   security; include the changelog edit in the same PR/commit series.
6. **Update documentation** when behavior, configuration, env vars, management
   endpoints, S3 compatibility, deployment, or operational procedures change:
   `README.md`, `.env.example`, `docs/s3-compatibility.md`, `docs/security.md`,
   `docs/operations.md`, `docs/architecture.md`, `docs/telegram-backend.md`,
   `docs/backups-and-recovery.md`, `docs/development.md`.
7. **Never commit secrets or user data:** no `.env`, keys, session files,
   database dumps, presigned URLs with real signatures, or real Telegram
   credentials.

## Coding guidelines

- **Language/tooling:** Go 1.26, standard library idioms, `log/slog`,
  `pgx/v5`, explicit SQL. Keep dependencies minimal and justified; avoid
  unnecessary frameworks.
- **Package boundaries matter:**
  - `internal/s3` owns S3 wire behavior (SigV4, XML, headers, status codes,
    `aws-chunked`); it should not know Telegram details.
  - `internal/storage/core` owns lifecycle, generations, chunking, checksums,
    manifests, multipart, cleanup, and reconciliation; it is independent of S3
    handlers and Telegram-specific types.
  - `internal/storage/backend.Backend` is the storage adapter contract. New
    backends must implement `Name`, `ProvisionChannel`, `PutObject`,
    `GetObject`, `DeleteObject`, `CheckChannel`, `Health`, and `Close`.
  - `internal/storage/encryption` owns envelope encryption; optional mode is
    decided per new object/session and **reads always follow persisted object
    metadata**, never current config alone.
- **Optional encryption invariants:**
  - `STORAGE_ENCRYPTION_ENABLED=false` stores new objects as plaintext with
    `{"version":1,"enabled":false}` metadata and no nonce/AAD; it must never
    silently encrypt new data or break legacy decryptability.
  - Existing encrypted objects remain readable when the matching KEK is
    configured (current or previous keys), even if encryption is disabled.
  - Wrapped DEKs, KEK IDs, nonces, and AAD stay in manifest metadata; master
    keys never enter PostgreSQL, logs, or Telegram.
- **Data safety:**
  - Never delete or overwrite live object data without explicit state
    transitions and cleanup jobs; failed replacements must leave the previous
    available generation intact.
  - Only `AVAILABLE` objects are listed/downloadable; degraded or corrupt
    objects must fail loudly, never serve unverified bytes.
  - Keep memory bounded to application chunk size; staging writes must respect
    the configured budget/semaphore.
- **Database changes:** add a new `migrations/NNNN_name.sql` with an up section
  and a `-- +migrate Down` section; never edit an applied migration. Update
  tests for schema changes. Use transactions, constraints, and explicit state
  checks.
- **S3 behavior changes:** update `docs/s3-compatibility.md`, preserve SigV4
  canonicalization/error semantics, and add AWS SDK v2 integration coverage.
- **Telegram adapter:** never log or return session strings, API hashes, phone
  numbers, login codes, passwords, or file references. Do not hardcode
  universal Telegram file limits; validate configurable limits against current
  Telegram docs/runtime behavior. Do not add account-rotation/flood-wait-evasion
  logic.
- **Security:** preserve constant-time comparisons for secrets, keep secret
  keys encrypted at rest with AAD, do not log secrets or object contents, and
  keep audit events free of secret material.
- **Errors and resources:** wrap errors with context, preserve sentinel errors
  for S3 mapping, always close readers/files, respect context cancellation, and
  avoid unbounded goroutines/buffers.
- **Formatting:** `gofmt -w .`; `go vet ./...` must pass cleanly. No generated
  secrets or build artifacts in the repository.

## Commits and pull requests

Use clear, focused commits, preferably [Conventional Commits](https://www.conventionalcommits.org/):

```text
feat(s3): add UploadPartCopy support
fix(storage): keep previous generation on failed overwrite
docs: document optional encryption key rotation
test(jobs): cover lease expiry recovery
chore(ci): add changelog validation to release workflow
```

Good commit/PR hygiene:

- Explain **why** and summarize the behavior change and tests run.
- Reference related issues (`Fixes #123`).
- Include changelog and documentation updates in the same PR.
- Keep the PR template checklist complete (tests, changelog, docs, security).
- Do not include unrelated vendored code, binaries, or generated artifacts.

## Adding a storage backend

1. Implement `internal/storage/backend.Backend` in a new
   `internal/storage/backend/<name>` package.
2. Handle channel provisioning idempotently and store only non-secret locator
   metadata in `storage_channels.metadata`; keep account credentials/session
   material in encrypted storage managed by the adapter.
3. Guarantee idempotent `PutObject` for a stable idempotency key, safe
   `GetObject` range reads, idempotent missing-object deletion, and health
   checks.
4. Wire it in `internal/app` behind `STORAGE_BACKEND`, validate settings in
   `internal/config`, update `.env.example`, docs, and tests (use the
   filesystem backend as the test model; do not call real external services in
   CI).

## Releasing (maintainers)

Releases follow [Semantic Versioning](https://semver.org/). The release workflow
is `.github/workflows/release.yml` and triggers on tags `vX.Y.Z` (including
pre-release suffixes such as `v0.2.0-rc.1`).

1. Ensure `main` is green and `CHANGELOG.md` has all changes under
   `## [Unreleased]`.
2. Promote the changelog:
   - rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD` (Keep a Changelog),
   - add a fresh empty `## [Unreleased]` section above it,
   - update comparison links at the bottom if present.
3. Commit the changelog and any version/docs updates.
4. Tag and push:
   ```bash
   git tag -a vX.Y.Z -m "tg-s3 vX.Y.Z"
   git push origin vX.Y.Z
   ```
5. The release workflow will:
   - run `go vet` and the full unit + PostgreSQL integration test suite,
   - validate the tag format and require a matching `CHANGELOG.md` section,
     using it as the GitHub Release body,
   - build static binaries (`server`, `worker`, `migrate`, `keygen`,
     `manifest-export`) for `linux/amd64`, `linux/arm64`, `darwin/amd64`,
     `darwin/arm64`, and `windows/amd64`, archive them with `README.md`,
     `LICENSE`, `CHANGELOG.md`, and publish `SHA256SUMS`,
   - build and push a multi-architecture container image
     (`linux/amd64`, `linux/arm64`) to
     `ghcr.io/<owner>/<repo>` with semver tags.
6. Verify the GitHub Release assets and GHCR image. Announce breaking changes
   and migration notes clearly.

Pre-release tags (e.g. `v0.2.0-rc.1`) are marked as prereleases and do not
receive the latest semver tag from `docker/metadata-action` by default.

## License

By contributing, you agree that your contributions are licensed under the MIT
License (see [LICENSE](LICENSE)), and you confirm you have the right to submit
them. No Contributor License Agreement is required.
