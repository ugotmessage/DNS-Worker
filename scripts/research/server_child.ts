/**
 * Benchmark server child process.
 * - Temporary SQLite + real migrations (path via env)
 * - HttpsServer (HTTP/2 TLS) on 127.0.0.1 only
 * - Hybrid public-origin strict AP token verification
 * - Instrumentation wrappers (pipeline.process, DB prepare) — no SSRF/pool monkeypatches
 */

import http from 'node:http';
import fs from 'node:fs';
import { PerformanceObserver, performance } from 'node:perf_hooks';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { initNodeGlobals } from '../../src/serverfull/cache';
import { initServerfullDb, NodeD1Database } from '../../src/serverfull/db';
import { HttpsServer } from '../../src/serverfull/http';
import { Env } from '../../src/types';
import { pipeline } from '../../src/pipeline';
import worker from '../../src/app';
import {
  dnsCache,
  setCachedDnsEntry,
  computeDnsCacheKey,
  buildDnsQueryVariantKey,
} from '../../src/pipeline/cache';
import { flushLogBatch } from '../../src/pipeline/logBatcher';
import { buildDNSQuery, buildResponse } from '../../src/utils/dns';
import {
  DEFAULT_DNS_CACHE_SIZE,
  PERF_ADMIN_HOST,
  PERF_PUBLIC_HOST,
  ResourceTracker,
} from './shared';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../..');

interface ServerMetricsState {
  pipeline_observations: number;
  cache_hit_count: number;
  upstream_request_count: number;
  successful_queries: number;
  stage_sums: Record<string, number>;
  stage_counts: Record<string, number>;
  token_lookup_count: number;
  db_prepare_count: number;
  db_total_ms: number;
  dns_lookup_count: number;
  dns_lookup_duration_ms: number;
  dns_cache_size: number;
}

function readEnv(name: string, required = true): string {
  const v = process.env[name];
  if (required && (!v || !v.trim())) {
    throw new Error(`Missing required env ${name}`);
  }
  return (v || '').trim();
}

function wrapDb(db: NodeD1Database, state: ServerMetricsState): NodeD1Database {
  const originalPrepare = db.prepare.bind(db);
  (db as any).prepare = (sql: string) => {
    state.db_prepare_count += 1;
    const isTokenLookup =
      /access_points/i.test(sql) && (/ap\.token|token\s*=/i.test(sql) || /findByKey|WHERE ap\.token/i.test(sql));
    // ProfileModel.findByKey SQL contains access_points + ap.token
    if (/FROM access_points/i.test(sql) && /token/i.test(sql)) {
      state.token_lookup_count += 1;
    } else if (isTokenLookup) {
      state.token_lookup_count += 1;
    }

    const stmt = originalPrepare(sql);
    // NodeD1 executes SQLite synchronously before returning its resolved Promise.
    // Measure invocation CPU wall time once; do not count awaiting unrelated microtasks.
    for (const name of ['first', 'all', 'run'] as const) {
      const original = stmt[name].bind(stmt);
      (stmt as any)[name] = (...args: any[]) => {
        const start = performance.now();
        try { return (original as (...args: any[]) => any)(...args); }
        finally { state.db_total_ms += performance.now() - start; }
      };
    }
    return stmt;
  };
  return db;
}

function installPipelineObserver(state: ServerMetricsState): void {
  const appFetch = worker.fetch.bind(worker);
  worker.fetch = async (...args) => {
    const start = performance.now();
    try { return await appFetch(...args); }
    finally {
      state.stage_sums.app_fetch_total = (state.stage_sums.app_fetch_total || 0) + performance.now() - start;
      state.stage_counts.app_fetch_total = (state.stage_counts.app_fetch_total || 0) + 1;
    }
  };
  const original = pipeline.process.bind(pipeline);
  pipeline.process = async (request, query, context) => {
    const result = await original(request, query, context);
    state.pipeline_observations += 1;
    const timings = result?.timings || {};
    if (timings.dns_cache_mem != null) {
      state.cache_hit_count += 1;
    }
    if (timings.upstream_fetch != null || timings.upstream_prepare != null) {
      // Count actual upstream fetch attempts when stage present
      if (timings.upstream_fetch != null) state.upstream_request_count += 1;
    }
    if (result && result.action !== 'FAIL' && result.answer && result.answer.length > 0) {
      state.successful_queries += 1;
    }
    for (const [k, v] of Object.entries(timings)) {
      state.stage_sums[k] = (state.stage_sums[k] || 0) + v;
      state.stage_counts[k] = (state.stage_counts[k] || 0) + 1;
    }
    state.dns_cache_size = dnsCache.size;
    return result;
  };
}

let cgroupStart: Record<string, number> = {};
function readCgroupCpu(): Record<string, number> {
  try { return Object.fromEntries(fs.readFileSync('/sys/fs/cgroup/cpu.stat','utf8').trim().split('\n').map(line => { const [k,v]=line.split(/\s+/);return [k,Number(v)]; })); }
  catch { return {}; }
}
function cgroupCpuDelta(): Record<string, number> {
  return Object.fromEntries(Object.entries(readCgroupCpu()).map(([k,v])=>[k,v-(cgroupStart[k]||0)]));
}

function snapshotMetrics(state: ServerMetricsState, resources: ResourceTracker) {
  const stage_timings_mean_ms: Record<string, number> = {};
  for (const k of Object.keys(state.stage_sums)) {
    stage_timings_mean_ms[k] =
      Math.round((state.stage_sums[k] / Math.max(1, state.stage_counts[k])) * 100) / 100;
  }
  return {
    pipeline_observations: state.pipeline_observations,
    cache_hit_count: state.cache_hit_count,
    upstream_request_count: state.upstream_request_count,
    successful_queries: state.successful_queries,
    token_lookup_count: state.token_lookup_count,
    stage_timings_mean_ms,
    db_ops: {
      prepare_count: state.db_prepare_count,
      total_ms: Math.round(state.db_total_ms * 100) / 100,
      token_sql_count: state.token_lookup_count,
    },
    dns_lookup: {
      observable: !process.versions.bun,
      count: state.dns_lookup_count,
      duration_ms: Math.round(state.dns_lookup_duration_ms * 100) / 100,
    },
    dns_cache_size: dnsCache.size,
    resources: resources.snapshot(),
    cgroup_cpu_delta: cgroupCpuDelta(),
    invariant_token_lookup_ge_success: state.token_lookup_count >= state.successful_queries,
  };
}

function resetCounters(state: ServerMetricsState): void {
  state.pipeline_observations = 0;
  state.cache_hit_count = 0;
  state.upstream_request_count = 0;
  state.successful_queries = 0;
  state.stage_sums = {};
  state.stage_counts = {};
  // Keep cumulative token/db/dns observers across scenario windows unless explicitly reset below
}

async function main(): Promise<void> {
  // Avoid assigning read-only Node 26 globals (e.g. navigator).
  initNodeGlobals();

  const dbPath = readEnv('PERF_DB_PATH');
  const certPath = readEnv('PERF_CERT_PATH');
  const keyPath = readEnv('PERF_KEY_PATH');
  const token = readEnv('PERF_ACCESS_TOKEN');
  const profileId = readEnv('PERF_PROFILE_ID');
  const httpsPort = Number(process.env.PERF_HTTPS_PORT || '0');
  const controlPort = Number(process.env.PERF_CONTROL_PORT || '0');
  const cacheSize = Number(process.env.DNS_CACHE_SIZE || DEFAULT_DNS_CACHE_SIZE);
  const upstreamUrl = process.env.PERF_UPSTREAM_URL?.trim() || '';

  const state: ServerMetricsState = {
    pipeline_observations: 0,
    cache_hit_count: 0,
    upstream_request_count: 0,
    successful_queries: 0,
    stage_sums: {},
    stage_counts: {},
    token_lookup_count: 0,
    db_prepare_count: 0,
    db_total_ms: 0,
    dns_lookup_count: 0,
    dns_lookup_duration_ms: 0,
    dns_cache_size: 0,
  };

  const resources = new ResourceTracker();
  const resourceTimer = setInterval(() => resources.sample(), 200);
  resourceTimer.unref?.();

  const dnsObserver = new PerformanceObserver((list) => {
    for (const entry of list.getEntries()) {
      if (entry.entryType === 'dns') {
        state.dns_lookup_count += 1;
        state.dns_lookup_duration_ms += entry.duration;
      }
    }
  });
  try {
    dnsObserver.observe({ entryTypes: ['dns'] as any, buffered: true });
  } catch {
    // dns entryType may be unavailable on some Node builds
  }

  let db = initServerfullDb(dbPath, REPO_ROOT, true);
  db = wrapDb(db, state);
  installPipelineObserver(state);
  if (process.env.PERF_POSITIVE_MISS === '1') {
    // Research-only controlled miss experiment: retain validation, filtering, TTLs
    // and logging, but decline answer-cache publication for matched positive queries.
    dnsCache.set = function () { return this; };
  }

  if (!httpsPort || !controlPort) {
    throw new Error('PERF_HTTPS_PORT and PERF_CONTROL_PORT must be set to concrete ports');
  }

  const publicOrigin = `https://${PERF_PUBLIC_HOST}:${httpsPort}`;
  const adminOrigin = `https://${PERF_ADMIN_HOST}:${httpsPort}`;

  const env: Env = {
    DB: db as any,
    ASSETS: null as any,
    JWT_SECRET: process.env.JWT_SECRET || 'perf_harness_jwt_secret_000000000000',
    DATABASE_SERVICE: 'File',
    SERVERFULL_DB_PATH: dbPath,
    SERVERFULL_HOST: '127.0.0.1',
    SERVERFULL_HTTPS_PORT: String(httpsPort),
    DNS_CACHE_SIZE: String(cacheSize),
    PUBLIC_DOH_ORIGIN: publicOrigin,
    ADMIN_WEB_ORIGIN: adminOrigin,
    HYBRID_ALLOW_LEGACY_TOKENS: 'false',
    FAIL_OPEN_UPSTREAM: upstreamUrl || 'https://dns.example/dns-query',
  };

  const httpsServer = new HttpsServer({
    port: httpsPort,
    host: '127.0.0.1',
    certPath,
    keyPath,
    env,
  });

  await httpsServer.start();

  const control = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', `http://127.0.0.1:${controlPort}`);
      if (req.method === 'GET' && url.pathname === '/health') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, httpsPort, publicHost: PERF_PUBLIC_HOST }));
        return;
      }
      if (req.method === 'GET' && url.pathname === '/metrics') {
        resources.sample();
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(snapshotMetrics(state, resources)));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/metrics/reset') {
        resources.reset();
        cgroupStart = readCgroupCpu();
        resetCounters(state);
        state.token_lookup_count = 0;
        state.db_prepare_count = 0;
        state.db_total_ms = 0;
        state.dns_lookup_count = 0;
        state.dns_lookup_duration_ms = 0;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/dns-cache/clear') {
        // DNS answer cache only — do not tear down TLS sessions.
        dnsCache.clear();
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, size: dnsCache.size }));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/dns-cache/plant') {
        // Smoke-only helper: plant a PASS cache entry so dns_cache_mem is observable offline.
        const body = await readBody(req);
        const parsed = body ? JSON.parse(body) : {};
        const domain = String(parsed.domain || 'example.com');
        const qtype = String(parsed.type || 'A');
        const query = buildDNSQuery(domain, qtype);
        const answer = buildResponse(query, qtype, '203.0.113.10', 60, 0);
        const fakeReq = new Request(`https://${PERF_PUBLIC_HOST}:${httpsPort}/${token}`, {
          method: 'POST',
          headers: {
            'content-type': 'application/dns-message',
            // Must match inbound handler CF-Connecting-IP bucketing used in buildDnsQueryVariantKey.
            'CF-Connecting-IP': '127.0.0.1',
          },
        });
        const variant = buildDnsQueryVariantKey(fakeReq, query);
        const cacheKey = await computeDnsCacheKey(profileId, domain, qtype, variant);
        setCachedDnsEntry(cacheKey, {
          profileId,
          answer,
          ttl: 60,
          action: 'PASS',
          reason: 'perf-plant',
          expiresAt: Date.now() + 60_000,
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, size: dnsCache.size }));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/logs/flush') {
        const t0 = performance.now();
        // Drain until empty (bounded iterations); do not await deferred 10s timers via waitUntil sync.
        let rounds = 0;
        for (; rounds < 50; rounds++) {
          await flushLogBatch(env);
          // Small yield for in-flight seal tasks
          await new Promise((r) => setTimeout(r, 20));
          const countRow = await db.prepare('SELECT COUNT(*) AS c FROM logs').first<{ c: number }>();
          void countRow;
          // flushLogBatch clears queue; break after a couple settled rounds
          if (rounds >= 2) break;
        }
        // Extra flushes for remaining batches (>40)
        for (let i = 0; i < 20; i++) {
          await flushLogBatch(env);
        }
        const drain_ms = performance.now() - t0;
        const row = await db.prepare('SELECT COUNT(*) AS c FROM logs').first<{ c: number }>();
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, actual: Number(row?.c || 0), drain_ms, rounds }));
        return;
      }
      if (req.method === 'GET' && url.pathname === '/logs/count') {
        const row = await db.prepare('SELECT COUNT(*) AS c FROM logs').first<{ c: number }>();
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ count: Number(row?.c || 0) }));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/shutdown') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        setTimeout(() => shutdown(0), 50);
        return;
      }
      res.writeHead(404);
      res.end('not found');
    } catch (err: any) {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Research control request failed' }));
    }
  });

  await new Promise<void>((resolve, reject) => {
    control.once('error', reject);
    control.listen(controlPort, '127.0.0.1', () => resolve());
  });

  // Ready banner — never include token / upstream path / profile id
  const ready = {
    ready: true,
    httpsPort,
    controlPort,
    publicHost: PERF_PUBLIC_HOST,
    adminHost: PERF_ADMIN_HOST,
    dnsCacheSize: cacheSize,
  };
  process.stdout.write(JSON.stringify(ready) + '\n');

  let shuttingDown = false;
  async function shutdown(code: number): Promise<void> {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(resourceTimer);
    try {
      dnsObserver.disconnect();
    } catch {
      /* ignore */
    }
    try {
      await flushLogBatch(env);
    } catch {
      /* ignore */
    }
    try {
      await httpsServer.stop();
    } catch {
      /* ignore */
    }
    await new Promise<void>((resolve) => control.close(() => resolve()));
    try {
      db.close();
    } catch {
      /* ignore */
    }
    process.exit(code);
  }

  process.on('SIGTERM', () => void shutdown(0));
  process.on('SIGINT', () => void shutdown(0));
}

function readBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

main().catch((err) => {
  console.error('[perf-server] fatal:', err?.message || err);
  process.exit(1);
});
