# DNS-Worker performance harness

Repeatable TypeScript benchmark harness (research only). Uses temporary SQLite + real migrations, HTTP/2 TLS fixture inbound, hybrid public-origin strict AP verification, and machine-readable JSON reports.

## Prerequisites

- Node ≥ 22 (tested on Node 26); Docker not required.
- If `src/lib/turso/embeddedMigrations.ts` is missing (gitignored), run once:
  `npx tsx scripts/generate-embedded-migrations.ts`

## Smoke (offline, no network)

```bash
npx tsx scripts/research/run_harness.ts --smoke --out-dir ./tmp/perf-results --tag smoke
# or
npx tsx test/test_performance_harness.ts
```

## Full measurement (caller-run)

```bash
PERF_UPSTREAM_URL='https://dns.nextdns.io/<your-path>' \
  npx tsx scripts/research/run_harness.ts \
    --out-dir ./tmp/perf-results \
    --tag baseline \
    --n 100 \
    --trials 3 \
    --concurrency 1,16,64 \
    --parallel
```

- Reports land in `<out-dir>/<tag>/benchmark-*.json` (also `benchmark-latest.json`).
- Reports store **upstream hostname only** (never full URL/path/token/profile id).
- Copy `scripts/research/` into an immutable baseline worktree to compare tags (`baseline` vs `optimized`).

## Scenarios

| Scenario | Notes |
|---|---|
| `direct_upstream` | HTTP/2 verified TLS to `PERF_UPSTREAM_URL`, cold vs reused connection |
| `worker_cold_cache` | Unique names / DNS cache clear; TLS session reused |
| `worker_hot_cache` | Warm then repeat same question |
| `local_block` | BLOCK rule, no upstream |
| smoke helpers | `smoke_auth`, `smoke_cache_plant` (offline) |

Worker profile: `log_retention_days=7`, `skip_log_on_pass=false`, `DNS_CACHE_SIZE=20000`.
