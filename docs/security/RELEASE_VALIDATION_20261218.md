# Compatibility release validation — in progress

This release integrates the existing performance changes and mandatory hybrid
origin security while preserving installed legacy bound AP profiles. It is not
merged into main and production cutover has not been completed.

## Verified

- Full serverfull frontend/backend build and TypeScript checks: passed.
- Node performance/security regression runner: 18/18 passed.
- Node security unit suite (Linux server transport suite excluded on macOS): passed.
- Synthetic legacy-token and trigger parser tests on Node and Bun: passed.
- The same compatibility and trigger tests on the target Linux amd64 host,
  Node 22.22.0: passed, including all 87 migrations.
- Updated deployment contract: 17/17 passed.
- Synthetic concurrent SQLite WAL ownership migration: 79 old-root writes and
  51 UID-10001 writes, zero errors, exact row count and integrity check passed;
  production-equivalent NORMAL synchronous mode and 5000 ms busy timeout.

## Image findings and release gate

Debian runtime scans remained blocked by unpatched HIGH findings. Candidate
runtime and guard now use digest-pinned official Alpine 3.24 / Bun 1.4.5 Alpine
with package upgrades. The 2026-12-17 candidate scans passed on amd64 and arm64,
but these are historical results and do not authorize a later release.

Fresh 2026-12-18 Trivy scanning of the actual target-host guard image found
CVE-2026-124747 in busybox, busybox-binsh and ssl_client (three HIGH package
findings, one CVE), fixed in 1.37.0-r35. Release remains blocked pending rebuilt
images, fresh actual-image scans and Linux isolated integration validation.
No vulnerability suppressions were added. Existing narrowly scoped, expiring
guard root-initialization misconfiguration exception is unchanged.

Target-host evaluation image builds use previously built distribution assets and
the canonical runtime stage. Canonical full Dockerfile builds and exact-commit
GitHub CodeQL, Trivy and security regression checks remain required. Evaluation
build success alone must not be reported as deployment success.

## Remaining acceptance

- Updated actual-image scans, native amd64 Bun QUIC/TLS/SQLite and guard checks.
- Full isolated container, egress, JWT, revocation and database-error tests.
- Exact-commit GitHub security gates.
- Fresh same-host backup, private signing-key continuity and safe volume ownership.
- Management Host/public installation origin and both token-length proxy routes.
- Controlled traffic switch with DNS/log continuity and rollback verification.

No real AP credential, signing secret, Cloudflare JWT or private query record is
included in this report or test fixtures.
