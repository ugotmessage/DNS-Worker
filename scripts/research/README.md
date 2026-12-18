# DNS-Worker performance harness

Repeatable TypeScript benchmark harness (research only). Uses temporary SQLite + real migrations, HTTP/2 TLS fixture inbound, hybrid public-origin strict AP verification, and machine-readable JSON reports.

## Prerequisites

Python 3 is required for the matrix/regression/summary scripts; matplotlib is only needed for plotting.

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

## Bun / isolated Docker lab

Use `bun scripts/research/run_harness.ts` with the same flags. The child inherits Bun
and runs TypeScript directly. Generate embedded migrations before mounting the source.
For resource-controlled comparison, use a throwaway container with read-only source,
`--cpus 1 --memory 512m --pids-limit 256`, a writable `/tmp` tmpfs, and a separate
results directory. Pass secrets through a mode-600 `--env-file`. Do not mount a real
service database or expose a public port. Include dependencies in the source image
or a read-only dependency volume. The research used the already available Bun 1.4.5
runtime image; no production containers were replaced.

`PERF_DIRECT_ONLY=1` runs only direct-upstream scenarios. Cold-connection requests own
independent sessions, including under concurrency. DNS-cold and TLS-cold are separate.
Worker cold names are synthetic `example.com` subdomains (usually NXDOMAIN); upstream
recursive cache state cannot be forced by this tool. Direct repeated positive names
are a useful lower bound, not an identical authoritative-cache workload.

## Component A/B and regressions

```bash
python3 scripts/research/run_transport_matrix.py --runtime node --out-dir ./tmp/matrix
# Same script supports --runtime bun when Bun is installed.
python3 scripts/research/run_regressions.py ./tmp/regressions.json
python3 scripts/research/summarize.py ./tmp/baseline/benchmark-latest.json ./tmp/optimized/benchmark-latest.json > ./tmp/comparison.csv
```

The matrix extracts security baseline `6e6f9e2d` to temporary trees and applies the
reviewable pool/validation patches separately and together. It records source hashes.
Transport probes use 128 requests per mode/concurrency and 50 safety-check samples;
these exploratory single runs complement the full three-trial benchmark.

Most regressions are offline; existing HTTP/3 transport tests contact public resolvers.
`test/research_http2_lookup_contract.ts` additionally checks the actual Node/Bun lookup
contract with a private canary. Node uses a deterministic DNS stub; Bun uses a public
wildcard DNS name resolving to loopback because Bun's builtin-module patching differs.
No private connection is allowed. DNS observation unavailable on Bun is reported as
unavailable, never interpreted as no lookups.

CPU/RSS refer to the test Worker process. The remote NextDNS server's CPU/RAM is not
observable; direct-client resource counters refer to the client only. Latency excludes
background drain; durable log totals are audited separately after bounded enrichment
settling. Query logs stay enabled, including cache hits in the corrected implementation.

`PERF_POSITIVE_MISS=1` runs a controlled same-question comparison: the research child
declines DNS-answer cache publication, then Worker and direct clients rotate the same
four positive domains. This is deliberately a miss experiment; validation, filters,
returned wire TTLs, encryption/privacy checks and query logs remain enabled. No such
switch exists in production code. `PERF_LOCAL_ONLY=1` measures warmed-cache and BLOCK
throughput only (one real warm-up per trial); use larger `--n` for sustained bursts.

The original Bun comparison emitted timeout-listener warnings from the benchmark
client's `stream.setTimeout` compatibility implementation. Both full A/B runs used
the same client. The final harness uses per-stream timers cleared on close to avoid
that client artifact; this does not modify the Worker's transport timeout behavior.

For a separate diagnostic run, set `PERF_CHILD_CPU_PROFILE_DIR` to a writable directory
and use `PERF_LOCAL_ONLY=1`. The child receives native `--cpu-prof`; profiled latency
is deliberately kept separate from unprofiled A/B. The optional `app_fetch_total`
stage includes routing/authentication/response finalization and overlaps the pipeline
stages; it must not be added to them. Raw profiles may expose local filesystem paths;
inspect and scan them before sharing. See [Bun profiling](https://bun.com/docs/project/benchmarking).

`profile_auth_sql.ts <output.json>` compares the general UNION lookup with the dedicated
bound-AP identity lookup in a synthetic SQLite fixture (5000 calls × 3 trials/mode,
alternating order, identities verified). It stores EXPLAIN QUERY PLAN and CPU counters.
The dedicated query still hits the database on every invocation. `plot_results.py`
renders the committed comparison files to a standalone SVG using matplotlib.

To reproduce the controlled AP-query A/B, run the matrix with `--suite ap`. It builds
both variants from the security baseline, applies identical pool/validation/cache
patches, then adds only `ap-identity.patch` to the optimized variant. Both run the
same final full-log harness (`C64`, `1000 × 3`, warmed cache + BLOCK). CPU/memory limits
are set externally. `--dry-run` checks extraction/patch application and source hashes
without contacting an upstream.

The historical AP SQL A/B deliberately uses `cache-correctness-v1.patch` on both sides
to reproduce the published measurements. That version conservatively capped all wire
TTLs at the shared cache expiry. The final application instead ages each RR independently
and handles negative SOA MINIMUM before aging; memory residency still expires at the
shortest valid lifetime / 300s cap. Mixed-record integration regressions and a new full
benchmark matrix verify the correction. Current `cache-correctness.patch` represents
that final behavior; the v1 patch remains only as a reproducibility artifact.
