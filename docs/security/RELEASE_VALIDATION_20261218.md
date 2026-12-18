# Production release validation — 2026-12-18

The performance and mandatory hybrid-security integration is deployed on the DNS
host. WEB1 and WEB2 were switched through graceful Nginx reload and verified to
have the same configuration. Main remains unmerged; PR #2 remains a draft.

Deployed source: `1f7a2dac01f21e9ba58f764ea4ae5c67913d6dfc`.
The subsequent documentation commit records deployment evidence; it does not
change the deployed runtime source.

## Continuity and security

- The original public DoH origin, bound AP identities/tokens and persistent signing
  key were preserved byte for byte. Existing Apple profiles do not require replacement.
- A private same-host SQLite backup passed integrity checks before the transition.
  The proven concurrent WAL procedure changed data/config ownership while the old
  root server continued serving DNS. New and old processes shared the same database;
  query records were not forked into a replacement copy.
- New app/guard health and real legacy GET/POST resolution were checked before
  changing the proxies. Both edges passed configuration validation and synchronization.
  Old bridge connections drained to zero; the old container stopped with exit 0.
- 500 consecutive synthetic public DNS probes spanning preparation, ownership
  migration, proxy cutover and old-container shutdown completed with zero failures.
  Separate post-cutover GET/POST probes and query-log increases also passed.
- Final SQLite integrity, original AP identity rows and signing-key bytes passed.
  New app restart count: zero. Data/config directories are UID/GID 10001, mode 0700;
  files are 0600. Configuration is mounted read-only.
- App and guard PID 1 are UID 10001, all five capability sets are zero,
  no-new-privileges is active and both root filesystems are read-only. The guard's
  finite root initialization remains required to install namespace firewall rules.
- Gray-origin management and direct-IP requests are denied; the management origin
  denies requests without signed Access and denies DoH protocol requests. Both edges
  independently denied management access without Access. Public management access
  redirects to Cloudflare Access; the application can fetch the pinned real JWKS.
- Frontend installation instructions use `PUBLIC_DOH_ORIGIN`. The old compiled-asset
  rewrite was removed; management Host is preserved. Public protocol routing admits
  existing 5–12 and new 26–32 character AP credentials, with database authorization
  on every query, including cache hits.

## Test gates

[Exact-commit checks](results/release-20261218/github-checks.json) include successful
CodeQL (including the CodeQL check, not only the analysis job), Trivy app/guard
images, filesystem/secret/config scans, Node security units and canonical full
Docker builds with the complete isolated lab.

The [actual target-host lab](results/release-20261218/target-isolated-summary-20261218.json)
also passed all 16 stages and cleanup: non-root preflight, migration byte integrity,
healthy runtimes, private canary controls, kernel egress restrictions, signed Access,
warm-cache AP/session revocation, database-error 503 and missing-guard failure.
Native amd64 Bun QUIC, TLS/PQC and SQLite probes passed. Local full build/typecheck,
18 performance/security regressions, Bun compatibility/parser checks and 17 deployment
contract checks passed.

## Images

| Component | Actual deployed image ID |
| --- | --- |
| App | `sha256:231862f503bd4131e9bbd919e4c0ceb7b2bd4a93e44136878d0d2e2f7cb8ffab` |
| Guard | `sha256:2c9acb2c9c7b80d9c283adb3c32d8898ad2d0a0f71350e15d4246278ad0aaf67` |

Both actual images were exported from the target and scanned on 2026-12-18:
zero HIGH/CRITICAL, zero secrets and zero failed misconfiguration findings reported.
See [app scan](results/release-20261218/app-trivy.json) and
[guard scan](results/release-20261218/guard-trivy.json). No vulnerability suppressions
were added; the existing expiring guard initialization exception is unchanged.

The fresh scan initially found BusyBox CVE-2026-124747 in three packages. Rebuilding
without cache upgraded to 1.37.0-r35 and cleared those findings. Yesterday's passing
scan was not reused. Debian candidates with unpatched HIGH findings were not deployed.

Target evaluation images use locally built distribution assets and the canonical
runtime stage; the target distribution SHA-256 matches the local build:
`561eb4ab94d216d779ce0110b050955d557736d047322b9e53aed549b6e51f68`.
The same source's complete canonical Dockerfile built and passed CI integration.
Production Compose pins the actual local image IDs and disables Watchtower updates
for these two containers; upstream changes require review and fresh security gates.

## Performance observations and limits

The existing [research baseline, profiling and A/B report](https://github.com/ugotmessage/DNS-Worker/blob/research/dns-performance/docs/research/dns-performance/REPORT.md)
remain the evidence for the integrated performance changes. Do not reinterpret
synthetic controlled results as guarantees for every client/network/policy.

A low-rate post-deployment observation used HTTP/2, one first connection plus 20
reused-connection samples per path, serial synthetic `example.com A` queries and
normal logging:

| Path | Mean ms | P50 ms | P95 ms | Errors |
| --- | ---: | ---: | ---: | ---: |
| Direct NextDNS | 4.29 | 4.29 | 5.15 | 0 |
| Worker through LAN TLS edge | 7.88 | 7.89 | 10.03 | 0 |
| Worker through public hairpin | 18.31 | 17.75 | 22.17 | 0 |

[Raw observations](results/release-20261218/live-network-observation-20261218.json).
This is not a controlled before/after deployment A/B or a measurement from an
external mobile network. It does **not** prove the live Worker is faster than direct
NextDNS. First-connection samples are separate, and sample size is too small for
strong tail-latency claims. Host storage showed substantial I/O waits during image
building and container creation; they subsided after the rollout. No host-wide
storage/daemon settings or unrelated applications were changed.

## Operational location and rollback

The active Compose project is `dns-worker-next`, configuration directory
`/opt/dns-worker-next`, loopback HTTP 18081 and restricted LAN bridge 10084. It mounts
the original external data/config volumes. The previous container/image, private
backups and previous edge configuration remain available. Only WEB1/WEB2 may reach
the LAN bridge. The old 10081 bridge was not repurposed.

Rollback requires starting and checking the previous runtime before restoring both
edge configurations. Keep the shared current database and signing key; restoring a
stale database backup would lose new query records. Migrations 0085/0086 are additive.
If new strong APs have been created after this rollout, verify that the fallback
runtime accepts them before switching; the older runtime/edge must not be assumed
to support new token formats. Do not delete legacy eligibility to force rotation.

Remaining acceptance: an authenticated browser check using the real allowed email
and an external iPhone/Mac network observation have not been recorded during this
rollout. Real-device installed-profile continuity is supported by unchanged AP/key
identity and live legacy protocol tests, rather than a claim that a phone was tested.
High-concurrency, multi-worker and broader policy/dataset work remain as described
in the research report. No guarantee of universal speed superiority or zero future
outages is made.

All published probes use synthetic questions. No real AP token, signing secret,
Cloudflare JWT, endpoint-specific upstream identifier or private query record is
included in the evidence.

## Follow-up: Access Point card origin fix (2026-12-18)

The Access Point management card still called `getDisplayOrigin` and therefore
showed/copied the administration origin, even though the main setup/download flow
already used `getDohOrigin`. The card now uses the public-origin helper as well.
A rendered synthetic Access Point and generated Apple profile both verified the
public endpoint and absence of the management endpoint. Frontend typecheck/build
passed. No real credentials were used in those checks.

This small frontend fix was deployed on both edges without restarting DNS. A
versioned static namespace is protected by the same Access auth_request; backend
HTML keeps its runtime config/CSP nonce and rewrites its main entry asset to the
new build. Both edge configuration hashes and entry-asset hashes match; unauthenticated
asset access returns 403. The active main asset is `index-CThu3zFz.js`, SHA-256
`7459ac8aa7481b1fa7384ce608ec9194a24307d79d60056506703fefda5c42f6`.

The temporary namespace is `/dns-public-ui-ap-origin-20261218/`. Remove its alias
and HTML sub_filter rules when the next backend image includes this frontend fix,
so future asset hashes are served by that image. The earlier deployment statement
that every frontend origin path was fixed was incomplete; this follow-up corrects it.
The verification browser required Access login, so a real authenticated visual
check is not claimed. Users should reload the existing management page to load the
new asset; existing working DNS profiles and tokens remain unchanged.
