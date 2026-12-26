# Security Policy

## Supported versions

tg-s3 is **experimental** software. Security fixes are made on `main` and, once
releases exist, on the latest released minor version. Older tags and the
Telegram MTProto/physical storage platform itself are not guaranteed to receive
backports.

| Version | Supported |
| --- | --- |
| `main` / latest release | ✅ |
| Older tags | Best effort only |

## Reporting a vulnerability

**Please do not report security vulnerabilities in public issues, pull requests,
or discussions.**

Use GitHub's private vulnerability reporting for this repository:

- Open the repository's **Security** tab → **Report a vulnerability**
  (GitHub Security Advisories), or
- Contact the repository maintainer privately via the contact method on their
  GitHub profile if private reporting is unavailable.

Include, as safely as possible:

- affected version/commit and deployment mode (`STORAGE_BACKEND`,
  `STORAGE_ENCRYPTION_ENABLED`, Compose vs. local),
- a clear description of the issue and impact,
- reproduction steps or a minimal proof-of-concept,
- relevant logs/request captures **with all secrets redacted**,
- suggested remediation if you have one.

**Do not include** real encryption keys, access key secrets, Telegram API
hashes/session strings, phone numbers, login codes, 2FA passwords, or other
people's data. Never test against Telegram accounts, channels, or infrastructure
you do not own or have explicit permission to test.

We will acknowledge reports on a best-effort basis, investigate, coordinate a
fix and disclosure, and credit reporters unless anonymity is requested.

## Scope

In scope:

- S3 authentication/authorization flaws (SigV4 verification, presigned URLs,
  tenant/bucket isolation, access key handling),
- signature/payload verification bypasses (`aws-chunked`, content hashing,
  checksum trailers, conditional writes),
- encryption/key-handling weaknesses in optional object encryption or
  at-rest secrets encryption (nonce reuse, AAD bypass, key exposure, mode
  confusion, plaintext leakage),
- metadata corruption, unauthorized cleanup/deletion, or path traversal in the
  filesystem backend,
- injection (SQL/command/template/XML), SSRF, denial of service with concrete
  impact,
- management API/console authentication bypass or secret disclosure,
- Telegram adapter session/credential disclosure or unsafe file-reference
  handling,
- supply-chain issues in repository workflows/scripts.

Out of scope:

- Vulnerabilities in Telegram's platform, MTProto protocol, or `gotd/td`
  itself (report those upstream; notify us if tg-s3 usage amplifies them),
- risks explicitly documented in `docs/security.md` and
  `docs/telegram-backend.md` (e.g. metadata/key loss resulting from an operator
  misplacing encryption keys, Telegram platform availability/retention,
  plaintext storage when `STORAGE_ENCRYPTION_ENABLED=false` was intentionally
  configured),
- missing S3 features listed as unsupported in `docs/s3-compatibility.md`,
- findings that require unrealistic preconditions or only affect outdated
  unsupported versions without a practical impact description.

## Security model and hardening

Read [docs/security.md](docs/security.md) for the threat model, optional
encryption semantics, key management/rotation, and at-rest protections for S3
secrets and Telegram sessions. Read
[docs/telegram-backend.md](docs/telegram-backend.md) for Telegram platform
risks and account/session handling.

Key operational reminders:

- Use TLS in front of both the S3 and management endpoints in production.
- Back up encryption keys (`STORAGE_ENCRYPTION_KEY`,
  `STORAGE_ENCRYPTION_PREVIOUS_KEYS`, `SECRETS_ENCRYPTION_KEY`) separately from
  database backups; losing them makes encrypted objects or stored secrets
  unrecoverable.
- Keep `MANAGEMENT_ADMIN_TOKEN` long, random, and secret.
- Do not commit `.env`, keys, dumps, or session material.

## Hardening suggestions that are not vulnerabilities

If a report describes defense-in-depth improvement without a concrete exploit
path, we may still address it but may not treat it as a security release.
Thank you for helping keep tg-s3 and its users safe.
