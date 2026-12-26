# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-26

### Added

- S3-compatible gateway implementing SigV4 header and presigned query
  authentication, `aws-chunked` streaming payloads with signed chunks and
  trailing checksum validation, bucket and object CRUD, metadata, `ListObjectsV2`
  pagination/delimiters (plus basic V1 listing), batch `DeleteObjects`,
  `CopyObject`, multipart upload lifecycle, byte ranges, and conditional
  requests.
- Storage core with explicit object lifecycle states, per-key generations for
  safe overwrites, bounded chunking and staging, chunk-level and manifest-level
  integrity checksums, and versioned manifest export.
- Optional application-level AES-256-GCM envelope encryption controlled by
  `STORAGE_ENCRYPTION_ENABLED` (with `STORAGE_ENCRYPTION_ALGORITHM`,
  `STORAGE_ENCRYPTION_KEY`, and optional previous keys for rotation).
- Telegram MTProto storage backend using `gotd/td`: private channel per bucket,
  one finalized document message per application chunk, deterministic
  idempotent retries, post-send retrieval verification, file-reference refresh
  on download, interactive phone/code/2FA login, and encrypted session/phone
  storage at rest.
- Filesystem storage backend for development, testing, and small deployments
  without Telegram.
- PostgreSQL metadata schema and embedded migration runner (`tg-s3-migrate
  up|down|status`).
- Durable PostgreSQL-backed job queue with leases, heartbeats, deduplication,
  retry backoff, and dead-letter state, plus worker for cleanup, multipart
  expiration sweeps, channel health checks, and full reconciliation/verification
  that marks damaged or unreadable objects `DEGRADED`.
- Management REST API and embedded operator console for users, encrypted access
  keys, buckets/channels, Telegram account lifecycle, manifests export, object
  inspection, jobs, reconciliation, upload pause/resume, audit events, and
  presigned URL generation.
- Structured logging and Prometheus metrics for HTTP/S3 requests, bytes
  transferred, job execution, and Go/process runtime collectors.
- Multi-stage Docker image, Docker Compose stack (`postgres`, one-shot
  `migrate`, `server`, `worker`), `.env.example`, Makefile, and CI workflow.
- Backup/restore scripts, secret generation helper, manifest export CLI, and
  rclone/AWS CLI configuration examples.
- Unit and PostgreSQL integration tests including real AWS SDK for Go v2 S3
  compatibility tests, encryption enabled/disabled mode transition tests,
  multipart corruption and reconciliation recovery tests, and encrypted
  Telegram session storage tests.
- Documentation covering architecture, S3 compatibility, security and optional
  encryption, Telegram backend setup/limitations, operations/configuration,
  backups and recovery, and development.
- Open-source project automation and community files: tag-triggered release
  workflow (tests, changelog validation, cross-platform binary archives with
  SHA256SUMS, GitHub Release publishing, and multi-arch GHCR container image),
  formatting check in CI, Dependabot configuration, issue/PR templates,
  `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `SUPPORT.md`,
  `AGENTS.md`, and this changelog.
- Repository/module path, documentation links, and release metadata aligned to
  `github.com/nahom-d54/tg-s3`.

### Fixed

- Telegram adapter now honors server-requested `FLOOD_WAIT` /
  `FLOOD_PREMIUM_WAIT` durations for control-plane RPCs (channel create/check,
  message send/fetch/delete, login/auth steps, self lookup, health check, and
  logout) instead of retrying before the wait elapsed; waits respect context
  cancellation and are logged with operation, wait seconds, and attempt count.
  MTProto file chunk upload/download flood waits remain handled internally by
  gotd.

### Security

- S3 secret access keys and Telegram MTProto sessions/phone numbers are always
  encrypted at rest with AES-256-GCM and record-bound AAD, independently of
  optional object-data encryption.
- Constant-time management admin bearer token verification and per-user bucket
  ownership enforcement.
- Audit events for administrative and security-sensitive operations without
  logging secrets, login codes/passwords, session material, or presigned
  signatures.

[Unreleased]: https://github.com/nahom-d54/tg-s3/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/nahom-d54/tg-s3/releases/tag/v0.1.0
