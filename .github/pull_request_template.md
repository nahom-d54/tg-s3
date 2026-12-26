## Summary

<!-- What does this PR change and why? -->

## Type of change

- [ ] Bug fix
- [ ] New feature / S3 compatibility improvement
- [ ] Storage backend / encryption / security change
- [ ] Documentation only
- [ ] Build / CI / deployment / dependency change
- [ ] Refactor (no behavior change)

## Related issues

<!-- e.g. Fixes #123 -->

## How was this tested?

<!-- List commands and results; mention anything not tested (e.g. live Telegram) honestly. -->

- [ ] `gofmt -l .` is clean
- [ ] `go vet ./...` passes
- [ ] `go test ./...` passes
- [ ] `TEST_DATABASE_URL=... go test -count=1 ./...` passes (if PostgreSQL available)
- [ ] S3-facing changes exercised through AWS SDK for Go v2 tests (if applicable)
- [ ] Docker build / Compose smoke test (if deployment changed)

## Changelog & docs

- [ ] `CHANGELOG.md` updated under `## [Unreleased]` (required for behavior, config, dependency, deployment, security, or user-facing changes — see `AGENTS.md`)
- [ ] Relevant docs updated (`README.md`, `.env.example`, `docs/*`)
- [ ] S3 compatibility matrix updated if S3 behavior changed (`docs/s3-compatibility.md`)

## Security checklist

- [ ] No secrets, credentials, session material, login codes/passwords, keys, or presigned signatures in code, tests, logs, or fixtures
- [ ] Optional encryption semantics preserved when touched (per-object metadata, disabled mode plaintext, legacy decryptability)
- [ ] Authorization/ownership checks and audit behavior preserved
- [ ] No new sensitive data in logs, error messages, or audit metadata

## Notes for reviewers

<!-- Breaking changes, migration notes, follow-ups, screenshots, etc. -->
