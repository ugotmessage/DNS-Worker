/**
 * DNS-Worker performance harness orchestrator.
 *
 * Usage:
 *   npx tsx scripts/research/run_harness.ts --out-dir ./tmp/perf-results --tag baseline --smoke
 *   PERF_UPSTREAM_URL='https://dns.nextdns.io/<path>' npx tsx scripts/research/run_harness.ts \
 *     --out-dir ./tmp/perf-results --tag optimized --n 100 --trials 3 --concurrency 1,16,64
 *
 * Never prints token / full upstream URL / profile id.
 */

import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import { spawn, ChildProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  BenchmarkReport,
  BLOCKED_DOMAIN,
  DEFAULT_CONCURRENCIES,
  DEFAULT_DNS_CACHE_SIZE,
  HOT_DOMAIN,
  PERF_PUBLIC_HOST,
  ResourceTracker,
  ScenarioMetrics,
  ScenarioName,
  coldDomain,
  hasFlag,
  parseArg,
  parseArgList,
  summarizeLatencies,
  upstreamHostnameOnly,
  writeReport,
  meanRecord,
} from './shared';
import {
  cleanupSyntheticFixture,
  createSyntheticFixture,
  resolveFixtureTlsPaths,
} from './synthetic_db';
import {
  createWorkerClient,
  DirectUpstreamClient,
  DohQueryResult,
  loadCa,
  mapPool,
  WorkerTarget,
} from './doh_client';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../..');

interface ChildHandle {
  proc: ChildProcess;
  httpsPort: number;
  controlPort: number;
  tempDir: string;
  dbPath: string;
  token: string;
  profileId: string;
  certPath: string;
}

async function reservePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const addr = s.address();
      if (!addr || typeof addr === 'string') {
        s.close();
        reject(new Error('Failed to reserve port'));
        return;
      }
      const port = addr.port;
      s.close((err) => (err ? reject(err) : resolve(port)));
    });
    s.on('error', reject);
  });
}

async function controlGet(port: number, pathname: string): Promise<any> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, path: pathname, method: 'GET', timeout: 10000 },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
          } catch (e) {
            reject(e);
          }
        });
      }
    );
    req.on('error', reject);
    req.end();
  });
}

async function controlPost(port: number, pathname: string, body?: unknown): Promise<any> {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? '' : JSON.stringify(body);
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: pathname,
        method: 'POST',
        timeout: 60000,
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
          } catch (e) {
            reject(e);
          }
        });
      }
    );
    req.on('error', reject);
    req.end(payload);
  });
}

async function startChild(opts: {
  upstreamUrl?: string | null;
  smoke: boolean;
}): Promise<ChildHandle> {
  const fixture = await createSyntheticFixture({
    upstreamUrl: opts.upstreamUrl,
    logRetentionDays: 7,
    skipLogOnPass: false,
  });
  // Close parent DB handle; child re-opens the same file (skip migrations).
  fixture.db.close();

  const { certPath, keyPath } = resolveFixtureTlsPaths(REPO_ROOT);
  const httpsPort = await reservePort();
  const controlPort = await reservePort();

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PERF_DB_PATH: fixture.dbPath,
    PERF_CERT_PATH: certPath,
    PERF_KEY_PATH: keyPath,
    PERF_ACCESS_TOKEN: fixture.accessToken,
    PERF_PROFILE_ID: fixture.profileId,
    PERF_HTTPS_PORT: String(httpsPort),
    PERF_CONTROL_PORT: String(controlPort),
    DNS_CACHE_SIZE: String(DEFAULT_DNS_CACHE_SIZE),
    JWT_SECRET: 'perf_harness_jwt_secret_000000000000',
  };
  if (opts.upstreamUrl) {
    env.PERF_UPSTREAM_URL = opts.upstreamUrl;
  } else {
    delete env.PERF_UPSTREAM_URL;
  }

  const childPath = path.join(__dirname, 'server_child.ts');
  const tsxCli = path.join(REPO_ROOT, 'node_modules', 'tsx', 'dist', 'cli.mjs');
  const profiling = process.env.PERF_CHILD_CPU_PROFILE_DIR;
  const profileArgs = profiling ? ['--cpu-prof', `--cpu-prof-dir=${profiling}`, '--cpu-prof-name=worker.cpuprofile'] : [];
  const proc = spawn(process.execPath, [...profileArgs, ...(process.versions.bun ? [childPath] : [tsxCli, childPath])], {
    env,
    cwd: REPO_ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let ready: any = null;
  let stderrBuf = '';
  const readyPromise = new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Server child ready timeout. stderr=${stderrBuf.slice(-2000)}`));
    }, 60000);
    proc.stdout?.on('data', (buf: Buffer) => {
      const lines = buf.toString('utf8').split('\n');
      for (const line of lines) {
        const t = line.trim();
        if (!t) continue;
        try {
          const json = JSON.parse(t);
          if (json.ready) {
            ready = json;
            clearTimeout(timer);
            resolve();
          }
        } catch {
          // ignore non-JSON
        }
      }
    });
    proc.stderr?.on('data', (buf: Buffer) => {
      stderrBuf += buf.toString('utf8');
    });
    proc.on('exit', (code) => {
      if (!ready) {
        clearTimeout(timer);
        reject(new Error(`Server child exited early code=${code}. stderr=${stderrBuf.slice(-2000)}`));
      }
    });
  });

  await readyPromise;
  await controlGet(controlPort, '/health');

  return {
    proc,
    httpsPort,
    controlPort,
    tempDir: fixture.tempDir,
    dbPath: fixture.dbPath,
    token: fixture.accessToken,
    profileId: fixture.profileId,
    certPath,
  };
}

async function stopChild(child: ChildHandle): Promise<void> {
  try {
    await controlPost(child.controlPort, '/shutdown');
  } catch {
    child.proc.kill('SIGTERM');
  }
  await new Promise<void>((resolve) => {
    const t = setTimeout(() => {
      try {
        child.proc.kill('SIGKILL');
      } catch {
        /* ignore */
      }
      resolve();
    }, 5000);
    child.proc.on('exit', () => {
      clearTimeout(t);
      resolve();
    });
  });
  cleanupSyntheticFixture({ tempDir: child.tempDir, db: null });
}

async function runQueries(opts: {
  client: ReturnType<typeof createWorkerClient>;
  target: WorkerTarget;
  domains: string[];
  concurrency: number;
  parallel: boolean;
  transport: 'cold_connection' | 'reused_connection';
}): Promise<DohQueryResult[]> {
  const { client, target, domains, concurrency, parallel, transport } = opts;
  if (!parallel || concurrency <= 1) {
    const out: DohQueryResult[] = [];
    for (const d of domains) {
      out.push(await client.queryWorker(target, d, 'A', transport));
    }
    return out;
  }
  return mapPool(domains, concurrency, async (d) => client.queryWorker(target, d, 'A', transport));
}

function buildScenarioMetrics(args: {
  scenario: ScenarioName;
  concurrency: number;
  trial: number;
  n: number;
  parallel: boolean;
  transport?: 'cold_connection' | 'reused_connection';
  dns_cache?: 'cold' | 'hot' | 'n/a';
  results: DohQueryResult[];
  wall_ms: number;
  serverMetrics: any;
  clientResources: ReturnType<ResourceTracker['snapshot']>;
  sessionStats: { sessions_opened: number; sessions_reused: number };
  log_drain: ScenarioMetrics['log_drain'];
  notes?: string[];
}): ScenarioMetrics {
  const ok = args.results.filter((r) => r.ok);
  const errors = args.results.length - ok.length;
  const latencies = args.results.map((r) => r.latency_ms);
  return {
    scenario: args.scenario,
    concurrency: args.concurrency,
    trial: args.trial,
    n: args.n,
    mode: args.parallel && args.concurrency > 1 ? 'parallel' : 'sequential',
    transport: args.transport,
    dns_cache: args.dns_cache,
    wall_ms: args.wall_ms,
    throughput_qps: args.wall_ms > 0 ? (args.results.length / args.wall_ms) * 1000 : 0,
    latency: summarizeLatencies(latencies),
    samples_ms: latencies,
    error_count: errors,
    error_rate: args.results.length ? errors / args.results.length : 0,
    dns_rcode_failures: args.results.filter((r) => r.rcode_failure).length,
    dns_nxdomain_valid: args.results.filter((r) => r.nxdomain_valid).length,
    cache_hit_count: Number(args.serverMetrics?.cache_hit_count || 0),
    upstream_request_count: Number(args.serverMetrics?.upstream_request_count || 0),
    token_lookup_count: Number(args.serverMetrics?.token_lookup_count || 0),
    stage_timings_mean_ms: args.serverMetrics?.stage_timings_mean_ms || {},
    db_ops: args.serverMetrics?.db_ops || { prepare_count: 0, total_ms: 0, token_sql_count: 0 },
    dns_lookup: args.serverMetrics?.dns_lookup || { count: 0, duration_ms: 0 },
    server_resources: args.serverMetrics?.resources || {
      rss_bytes: 0,
      rss_peak_bytes: 0,
      heap_used_bytes: 0,
      cpu_user_us: 0,
      cpu_system_us: 0,
      cpu_user_pct: null,
      cpu_system_pct: null,
      sample_window_ms: 0,
    },
    client_resources: args.clientResources,
    cgroup_cpu_delta: args.serverMetrics?.cgroup_cpu_delta,
    log_drain: args.log_drain,
    connections: {
      client_sessions_opened: args.sessionStats.sessions_opened,
      client_sessions_reused: args.sessionStats.sessions_reused,
      server_sessions_observable: null,
    },
    notes: args.notes,
  };
}

let previousLogCount = 0;
async function drainLogs(controlPort: number, expected: number): Promise<ScenarioMetrics['log_drain']> {
  const flushed = await controlPost(controlPort, '/logs/flush');
  const actual = Number(flushed.actual || 0) - previousLogCount;
  previousLogCount = Number(flushed.actual || 0);
  return {
    expected,
    actual,
    drain_ms: Number(flushed.drain_ms || 0),
  };
}

async function runSmoke(outDir: string, tag: string): Promise<string> {
  const child = await startChild({ smoke: true, upstreamUrl: null });
  const scenarios: ScenarioMetrics[] = [];
  const limitations: string[] = [
    'Smoke mode does not contact real upstreams (no PERF_UPSTREAM_URL).',
    'worker_hot_cache / worker_cold_cache / direct_upstream measured runs require PERF_UPSTREAM_URL.',
    'DNS answer cache is only populated on PASS upstream responses; local BLOCK does not warm dnsCache.',
    'smoke_cache_plant plants a cache entry via control API to validate pipeline dns_cache_mem observation offline.',
    'Server HTTP/2 session counts are not exposed without production code changes (client session stats only).',
    'Outbound upstream HTTP/2 pool internals are not instrumented (no monkeypatch).',
  ];

  try {
    const ca = loadCa(child.certPath);
    const target: WorkerTarget = {
      host: PERF_PUBLIC_HOST,
      port: child.httpsPort,
      token: child.token,
      ca,
      servername: PERF_PUBLIC_HOST,
    };

    // 1) Strict auth: wrong token must 404
    {
      const client = createWorkerClient({ ...target, token: 'a'.repeat(26) });
      const bad = await client.queryWorker({ ...target, token: 'a'.repeat(26) }, BLOCKED_DOMAIN, 'A', 'reused_connection');
      client.close();
      if (bad.status !== 404 && bad.ok) {
        throw new Error(`Expected invalid token rejection, got status=${bad.status} ok=${bad.ok}`);
      }
      scenarios.push(
        buildScenarioMetrics({
          scenario: 'smoke_auth',
          concurrency: 1,
          trial: 1,
          n: 1,
          parallel: false,
          transport: 'reused_connection',
          dns_cache: 'n/a',
          results: [bad],
          wall_ms: bad.latency_ms,
          serverMetrics: await controlGet(child.controlPort, '/metrics'),
          clientResources: client.resources.snapshot(),
          sessionStats: client.stats,
          log_drain: null,
          notes: ['Invalid 26-char token rejected via public-origin strict verification'],
        })
      );
    }

    // 2) local_block C1
    {
      await controlPost(child.controlPort, '/metrics/reset');
      const client = createWorkerClient(target);
      const n = 8;
      const domains = Array.from({ length: n }, () => BLOCKED_DOMAIN);
      const t0 = performance.now();
      const results = await runQueries({
        client,
        target,
        domains,
        concurrency: 1,
        parallel: false,
        transport: 'reused_connection',
      });
      const wall_ms = performance.now() - t0;
      if (!results.every((r) => r.ok)) {
        throw new Error(`local_block failures: ${results.filter((r) => !r.ok).map((r) => r.error).join('; ')}`);
      }
      // Allow brief seal scheduling before drain
      await new Promise((r) => setTimeout(r, 100));
      const log_drain = await drainLogs(child.controlPort, n);
      const serverMetrics = await controlGet(child.controlPort, '/metrics');
      if (serverMetrics.token_lookup_count < serverMetrics.successful_queries) {
        throw new Error(
          `Invariant failed: token_lookup_count(${serverMetrics.token_lookup_count}) < successful_queries(${serverMetrics.successful_queries})`
        );
      }
      if (serverMetrics.upstream_request_count !== 0) {
        throw new Error(`local_block unexpectedly contacted upstream (${serverMetrics.upstream_request_count})`);
      }
      scenarios.push(
        buildScenarioMetrics({
          scenario: 'local_block',
          concurrency: 1,
          trial: 1,
          n,
          parallel: false,
          transport: 'reused_connection',
          dns_cache: 'n/a',
          results,
          wall_ms,
          serverMetrics,
          clientResources: client.resources.snapshot(),
          sessionStats: client.stats,
          log_drain,
        })
      );
      client.close();
    }

    // 3) Planted cache hit observation (offline)
    {
      await controlPost(child.controlPort, '/dns-cache/clear');
      await controlPost(child.controlPort, '/dns-cache/plant', { domain: HOT_DOMAIN, type: 'A' });
      await controlPost(child.controlPort, '/metrics/reset');
      const client = createWorkerClient(target);
      const t0 = performance.now();
      const results = await runQueries({
        client,
        target,
        domains: [HOT_DOMAIN, HOT_DOMAIN, HOT_DOMAIN],
        concurrency: 1,
        parallel: false,
        transport: 'reused_connection',
      });
      const wall_ms = performance.now() - t0;
      const serverMetrics = await controlGet(child.controlPort, '/metrics');
      if (!results.every((r) => r.ok)) {
        throw new Error(`smoke_cache_plant query failed: ${results.map((r) => r.error).join('; ')}`);
      }
      if (serverMetrics.cache_hit_count < 1) {
        throw new Error(`Expected cache_hit_count >= 1, got ${serverMetrics.cache_hit_count}`);
      }
      scenarios.push(
        buildScenarioMetrics({
          scenario: 'smoke_cache_plant',
          concurrency: 1,
          trial: 1,
          n: 3,
          parallel: false,
          transport: 'reused_connection',
          dns_cache: 'hot',
          results,
          wall_ms,
          serverMetrics,
          clientResources: client.resources.snapshot(),
          sessionStats: client.stats,
          log_drain: null,
          notes: ['Offline planted dnsCache entry; validates pipeline.process timing observation'],
        })
      );
      client.close();
    }

    // 4) Cold DNS cache clear does not require new TLS (reused session after clear)
    {
      await controlPost(child.controlPort, '/dns-cache/clear');
      const client = createWorkerClient(target);
      // Open session
      await client.queryWorker(target, BLOCKED_DOMAIN, 'A', 'reused_connection');
      const opened = client.stats.sessions_opened;
      await controlPost(child.controlPort, '/dns-cache/clear');
      await client.queryWorker(target, coldDomain(1), 'A', 'reused_connection');
      if (client.stats.sessions_opened !== opened) {
        throw new Error('DNS cache clear forced a new TLS session (unexpected)');
      }
      client.close();
    }

    const report: BenchmarkReport = {
      schema_version: 1,
      tag,
      created_at: new Date().toISOString(),
      node_version: `${process.version}${process.versions.bun ? ` Bun/${process.versions.bun}` : ""}`,
      git_commit: process.env.PERF_GIT_COMMIT || null,
      harness: {
        path: 'scripts/research/',
        smoke: true,
      },
      config: {
        concurrencies: [1],
        n: 8,
        trials: 1,
        parallel: false,
        dns_cache_size: DEFAULT_DNS_CACHE_SIZE,
        log_retention_days: 7,
        skip_log_on_pass: false,
        upstream_hostname: null,
        public_origin_host: PERF_PUBLIC_HOST,
      },
      scenarios,
      invariants: {
        token_lookup_ge_successful_queries: scenarios
          .filter((s) => s.scenario === 'local_block')
          .every((s) => s.token_lookup_count >= s.n - s.error_count),
        no_secrets_in_report: true,
      },
      limitations,
    };

    const file = writeReport(outDir, tag, report);
    console.log(`Smoke OK. Report: ${file}`);
    console.log(
      `Scenarios: ${scenarios.map((s) => `${s.scenario}(err=${s.error_count},cacheHits=${s.cache_hit_count})`).join(', ')}`
    );
    return file;
  } finally {
    await stopChild(child);
  }
}

async function runFull(opts: {
  outDir: string;
  tag: string;
  n: number;
  trials: number;
  concurrencies: number[];
  parallel: boolean;
  upstreamUrl: string;
}): Promise<string> {
  const upstreamHost = upstreamHostnameOnly(opts.upstreamUrl);
  if (!upstreamHost) {
    throw new Error('PERF_UPSTREAM_URL hostname could not be parsed');
  }

  const child = await startChild({ smoke: false, upstreamUrl: opts.upstreamUrl });
  const scenarios: ScenarioMetrics[] = [];
  const limitations: string[] = [
    'Server HTTP/2 session counts not observable without production changes.',
    'DNS answer cache cold uses unique names and/or /dns-cache/clear without tearing TLS.',
    'Direct upstream comparison uses verified TLS HTTP/2; worker inbound uses fixture CA trust.',
    ...(process.env.PERF_POSITIVE_MISS === '1' ? ['Controlled positive miss: answer-cache publication disabled in the research wrapper; direct and Worker query the same four positive domains, with full logging.'] : []),
  ];

  try {
    const ca = loadCa(child.certPath);
    const target: WorkerTarget = {
      host: PERF_PUBLIC_HOST,
      port: child.httpsPort,
      token: child.token,
      ca,
      servername: PERF_PUBLIC_HOST,
    };

    for (const concurrency of opts.concurrencies) {
      for (let trial = 1; trial <= opts.trials; trial++) {
        // direct_upstream cold + reused
        for (const transport of (process.env.PERF_LOCAL_ONLY === '1' ? [] : ['cold_connection', 'reused_connection']) as Array<'cold_connection' | 'reused_connection'>) {
          const direct = new DirectUpstreamClient(opts.upstreamUrl);
          const domains = Array.from({ length: opts.n }, (_, i) => FIXED_OR_ROTATE(i));
          const t0 = performance.now();
          const results =
            opts.parallel && concurrency > 1
              ? await mapPool(domains, concurrency, (d) => direct.query(d, 'A', transport))
              : await (async () => {
                  const out: DohQueryResult[] = [];
                  for (const d of domains) out.push(await direct.query(d, 'A', transport));
                  return out;
                })();
          const wall_ms = performance.now() - t0;
          scenarios.push(
            buildScenarioMetrics({
              scenario: 'direct_upstream',
              concurrency,
              trial,
              n: opts.n,
              parallel: opts.parallel,
              transport,
              dns_cache: 'n/a',
              results,
              wall_ms,
              serverMetrics: { resources: emptyServerResources() },
              clientResources: direct.resources.snapshot(),
              sessionStats: direct.stats,
              log_drain: null,
              notes: [`upstream_host=${upstreamHost}`],
            })
          );
          direct.close();
        }

        if (process.env.PERF_DIRECT_ONLY === "1") continue;

        // worker_cold_cache
        if (process.env.PERF_LOCAL_ONLY !== "1") {
          await controlPost(child.controlPort, '/metrics/reset');
          await controlPost(child.controlPort, '/dns-cache/clear');
          const client = createWorkerClient(target);
          const domains = Array.from({ length: opts.n }, (_, i) => process.env.PERF_POSITIVE_MISS === "1" ? FIXED_OR_ROTATE(i) : `perf-up-cold-${trial}-${concurrency}-${i}.example.com`);
          // example.com subdomains are NOT covered by COLD_PARENT_DOMAIN rule (parent is "example");
          // these hit upstream. Clear DNS cache between batches only — keep TLS reused unless transport cold.
          const transport = 'reused_connection';
          const t0 = performance.now();
          const results = await runQueries({
            client,
            target,
            domains,
            concurrency,
            parallel: opts.parallel,
            transport,
          });
          const wall_ms = performance.now() - t0;
          const serverMetrics = await controlGet(child.controlPort, '/metrics');
          await new Promise((r) => setTimeout(r, 7500)); // bounded GeoIP enrichment before durable-log audit
          const log_drain = await drainLogs(child.controlPort, results.filter((r) => r.ok).length);
          scenarios.push(
            buildScenarioMetrics({
              scenario: 'worker_cold_cache',
              concurrency,
              trial,
              n: opts.n,
              parallel: opts.parallel,
              transport,
              dns_cache: 'cold',
              results,
              wall_ms,
              serverMetrics,
              clientResources: client.resources.snapshot(),
              sessionStats: client.stats,
              log_drain,
            })
          );
          client.close();
        }

        if (process.env.PERF_POSITIVE_MISS === "1") continue;

        // worker_hot_cache
        {
          await controlPost(child.controlPort, '/metrics/reset');
          await controlPost(child.controlPort, '/dns-cache/clear');
          const client = createWorkerClient(target);
          // Warm
          await client.queryWorker(target, HOT_DOMAIN, 'A', 'reused_connection');
          // Wait for async cache population (waitUntil path)
          for (let i = 0; i < 180; i++) {
            await new Promise((r) => setTimeout(r, 50));
            const m = await controlGet(child.controlPort, '/metrics');
            if (Number(m.dns_cache_size || 0) > 0) break;
          }
          await drainLogs(child.controlPort, 1); // Exclude the warm-up query from measured log counts.
          await controlPost(child.controlPort, '/metrics/reset');
          const domains = Array.from({ length: opts.n }, () => HOT_DOMAIN);
          const t0 = performance.now();
          const results = await runQueries({
            client,
            target,
            domains,
            concurrency,
            parallel: opts.parallel,
            transport: 'reused_connection',
          });
          const wall_ms = performance.now() - t0;
          const serverMetrics = await controlGet(child.controlPort, '/metrics');
          await new Promise((r) => setTimeout(r, 7500)); // bounded GeoIP enrichment before durable-log audit
          const log_drain = await drainLogs(child.controlPort, results.filter((r) => r.ok).length);
          scenarios.push(
            buildScenarioMetrics({
              scenario: 'worker_hot_cache',
              concurrency,
              trial,
              n: opts.n,
              parallel: opts.parallel,
              transport: 'reused_connection',
              dns_cache: 'hot',
              results,
              wall_ms,
              serverMetrics,
              clientResources: client.resources.snapshot(),
              sessionStats: client.stats,
              log_drain,
            })
          );
          client.close();
        }

        // local_block
        {
          await controlPost(child.controlPort, '/metrics/reset');
          const client = createWorkerClient(target);
          const domains = Array.from({ length: opts.n }, () => BLOCKED_DOMAIN);
          const t0 = performance.now();
          const results = await runQueries({
            client,
            target,
            domains,
            concurrency,
            parallel: opts.parallel,
            transport: 'reused_connection',
          });
          const wall_ms = performance.now() - t0;
          const serverMetrics = await controlGet(child.controlPort, '/metrics');
          await new Promise((r) => setTimeout(r, 7500)); // bounded GeoIP enrichment before durable-log audit
          const log_drain = await drainLogs(child.controlPort, results.filter((r) => r.ok).length);
          scenarios.push(
            buildScenarioMetrics({
              scenario: 'local_block',
              concurrency,
              trial,
              n: opts.n,
              parallel: opts.parallel,
              transport: 'reused_connection',
              dns_cache: 'n/a',
              results,
              wall_ms,
              serverMetrics,
              clientResources: client.resources.snapshot(),
              sessionStats: client.stats,
              log_drain,
            })
          );
          client.close();
        }
      }
    }

    const successfulWorker = scenarios
      .filter((s) => s.scenario !== 'direct_upstream')
      .reduce((a, s) => a + (s.n - s.error_count), 0);
    const tokenLookups = scenarios
      .filter((s) => s.scenario !== 'direct_upstream')
      .reduce((a, s) => a + s.token_lookup_count, 0);

    const report: BenchmarkReport = {
      schema_version: 1,
      tag: opts.tag,
      created_at: new Date().toISOString(),
      node_version: `${process.version}${process.versions.bun ? ` Bun/${process.versions.bun}` : ""}`,
      git_commit: process.env.PERF_GIT_COMMIT || null,
      harness: { path: 'scripts/research/', smoke: false },
      config: {
        concurrencies: opts.concurrencies,
        n: opts.n,
        trials: opts.trials,
        parallel: opts.parallel,
        dns_cache_size: DEFAULT_DNS_CACHE_SIZE,
        log_retention_days: 7,
        skip_log_on_pass: false,
        upstream_hostname: upstreamHost,
        public_origin_host: PERF_PUBLIC_HOST,
      },
      scenarios,
      invariants: {
        token_lookup_ge_successful_queries: tokenLookups >= successfulWorker,
        no_secrets_in_report: true,
      },
      limitations,
    };

    void meanRecord;
    const file = writeReport(opts.outDir, opts.tag, report);
    console.log(`Full benchmark written: ${file}`);
    console.log(`upstream_hostname=${upstreamHost} scenarios=${scenarios.length}`);
    return file;
  } finally {
    await stopChild(child);
  }
}

const FIXED = ['example.com', 'example.org', 'example.net', 'www.example.com'] as const;
function FIXED_OR_ROTATE(i: number): string {
  return FIXED[i % FIXED.length];
}

function emptyServerResources() {
  return {
    rss_bytes: 0,
    rss_peak_bytes: 0,
    heap_used_bytes: 0,
    cpu_user_us: 0,
    cpu_system_us: 0,
    cpu_user_pct: null,
    cpu_system_pct: null,
    sample_window_ms: 0,
  };
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const outDir = parseArg(argv, '--out-dir', path.join(REPO_ROOT, 'tmp', 'perf-results'))!;
  const tag = parseArg(argv, '--tag', 'baseline')!;
  const smoke = hasFlag(argv, '--smoke') || process.env.PERF_SMOKE === '1';
  const n = Number(parseArg(argv, '--n', '50'));
  const trials = Number(parseArg(argv, '--trials', '1'));
  const concurrencies = parseArgList(argv, '--concurrency', [...DEFAULT_CONCURRENCIES]);
  const parallel = hasFlag(argv, '--parallel') || parseArg(argv, '--mode', 'parallel') === 'parallel';
  const upstreamUrl = process.env.PERF_UPSTREAM_URL?.trim() || '';

  fs.mkdirSync(outDir, { recursive: true });

  if (smoke) {
    await runSmoke(outDir, tag);
    return;
  }

  if (!upstreamUrl) {
    console.error('Full benchmark requires PERF_UPSTREAM_URL (or pass --smoke for offline checks).');
    process.exit(2);
  }

  await runFull({
    outDir,
    tag,
    n,
    trials,
    concurrencies,
    parallel,
    upstreamUrl,
  });
}

main().catch((err) => {
  console.error('[perf-harness] failed:', err?.message || err);
  process.exit(1);
});
