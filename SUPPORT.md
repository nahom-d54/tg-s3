# Support

Thanks for using tg-s3! It is an experimental, self-hosted project maintained
on a best-effort basis.

## Read the docs first

- [README.md](README.md) — overview, quick start, optional encryption
- [docs/operations.md](docs/operations.md) — configuration, management API,
  jobs, metrics, troubleshooting
- [docs/s3-compatibility.md](docs/s3-compatibility.md) — supported/unsupported
  S3 behavior
- [docs/security.md](docs/security.md) — encryption modes, key management,
  security model
- [docs/telegram-backend.md](docs/telegram-backend.md) — Telegram account
  setup, login flow, limitations, proof-of-concept checklist
- [docs/backups-and-recovery.md](docs/backups-and-recovery.md) — backup and
  restore procedures
- [docs/development.md](docs/development.md) — build/test/development setup
- [docs/architecture.md](docs/architecture.md) — design and data model

## Getting help

- **Bug reports / feature requests:** open an issue using the templates in
  `.github/ISSUE_TEMPLATE/`. Include version/commit, deployment mode, backend,
  encryption on/off, and reproduction details. Redact all secrets, tokens,
  session data, and presigned URLs.
- **Questions / discussions:** open a GitHub Discussion or an issue clearly
  marked as a question, after checking existing issues and docs.
- **Security vulnerabilities:** follow [SECURITY.md](SECURITY.md) and report
  privately — never in public issues.
- **Code of Conduct concerns:** follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## What to include in a bug report

- tg-s3 version (from `GET /api/v1/status` or container image tag),
- deployment (Docker Compose or local), `STORAGE_BACKEND`,
  `STORAGE_ENCRYPTION_ENABLED` (never include keys),
- client tool and version (AWS CLI, AWS SDK language/version, rclone, etc.)
  and whether path-style addressing is enabled,
- minimal reproduction steps and observed vs. expected behavior,
- relevant sanitized logs (request IDs `x-amz-request-id` help) and job status.

## Scope of community support

Maintainers cannot recover lost encryption keys, Telegram accounts, revoked
sessions, deleted Telegram channels/messages, or data lost because no backup
was taken. Problems caused by Telegram API/platform changes, restrictions, or
terms are outside the project's control; see
[docs/telegram-backend.md](docs/telegram-backend.md).
