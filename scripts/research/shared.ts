/**
 * Shared types/helpers for the DNS-Worker performance harness.
 * Never log tokens, profile IDs, or full upstream URL paths.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export const PERF_PUBLIC_HOST = 'doh.dns.local';
export const PERF_ADMIN_HOST = 'admin.dns.local';
export const BLOCKED_DOMAIN = 'blocked.example';
export const HOT_DOMAIN = 'example.com';
export const COLD_PARENT_DOMAIN = 'example';
export const FIXED_PUBLIC_DOMAINS = [
  'example.com',
  'example.org',
  'example.net',
  'www.example.com',
] as const;

export const DEFAULT_CONCURRENCIES = [1, 16, 64] as const;
export const DEFAULT_DNS_CACHE_SIZE = 20000;
export const ZBASE32 = 'ybndrfg8ejkmcpqxot1uwisza345h769';

export type ScenarioName =
  | 'direct_upstream'
  | 'worker_cold_cache'
  | 'worker_hot_cache'
  | 'local_block'
  | 'smoke_auth'
  | 'smoke_cache_plant';

export type TransportMode = 'cold_connection' | 'reused_connection';

export interface LatencyStats {
  count: number;
  mean_ms: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  min_ms: number;
  max_ms: number;
}

export interface ScenarioMetrics {
  scenario: ScenarioName;
  concurrency: number;
  trial: number;
  n: number;
  mode: 'sequential' | 'parallel';
  transport?: TransportMode;
  dns_cache?: 'cold' | 'hot' | 'n/a';
  wall_ms: number;
  throughput_qps: number;
  latency: LatencyStats;
  samples_ms: number[];
  error_count: number;
  error_rate: number;
  dns_rcode_failures: number;
  dns_nxdomain_valid: number;
  cache_hit_count: number;
  upstream_request_count: number;
  token_lookup_count: number;
  stage_timings_mean_ms: Record<string, number>;
  db_ops: {
    prepare_count: number;
    total_ms: number;
    token_sql_count: number;
  };
  dns_lookup: {
    count: number;
    duration_ms: number;
  };
  server_resources: ResourceSnapshot;
  client_resources: ResourceSnapshot;
  cgroup_cpu_delta?: Record<string, number>;
  log_drain: {
    expected: number;
    actual: number;
    drain_ms: number;
  } | null;
  connections: {
    client_sessions_opened: number;
    client_sessions_reused: number;
    server_sessions_observable: number | null;
  };
  notes?: string[];
}

export interface ResourceSnapshot {
  rss_bytes: number;
  rss_peak_bytes: number;
  heap_used_bytes: number;
  cpu_user_us: number;
  cpu_system_us: number;
  cpu_user_pct: number | null;
  cpu_system_pct: number | null;
  sample_window_ms: number;
}

export interface BenchmarkReport {
  schema_version: 1;
  tag: string;
  created_at: string;
  node_version: string;
  git_commit: string | null;
  harness: {
    path: string;
    smoke: boolean;
  };
  config: {
    concurrencies: number[];
    n: number;
    trials: number;
    parallel: boolean;
    dns_cache_size: number;
    log_retention_days: number;
    skip_log_on_pass: false;
    upstream_hostname: string | null;
    public_origin_host: string;
  };
  scenarios: ScenarioMetrics[];
  invariants: {
    token_lookup_ge_successful_queries: boolean;
    no_secrets_in_report: boolean;
  };
  limitations: string[];
}

export function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  if (sorted.length === 1) return sorted[0];
  const idx = (p / 100) * (sorted.length - 1);
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  if (lo === hi) return sorted[lo];
  const w = idx - lo;
  return sorted[lo] * (1 - w) + sorted[hi] * w;
}

export function summarizeLatencies(samplesMs: number[]): LatencyStats {
  const sorted = [...samplesMs].sort((a, b) => a - b);
  const count = sorted.length;
  const sum = sorted.reduce((a, b) => a + b, 0);
  return {
    count,
    mean_ms: count ? sum / count : 0,
    p50_ms: percentile(sorted, 50),
    p95_ms: percentile(sorted, 95),
    p99_ms: percentile(sorted, 99),
    min_ms: count ? sorted[0] : 0,
    max_ms: count ? sorted[count - 1] : 0,
  };
}

export function generateAccessToken(length = 26): string {
  const bytes = crypto.randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += ZBASE32[bytes[i] % 32];
  }
  return out;
}

/** Extract hostname only; never return path/query/userinfo. */
export function upstreamHostnameOnly(raw: string | undefined | null): string | null {
  if (!raw || !raw.trim()) return null;
  try {
    let parseable = raw.trim();
    if (parseable.startsWith('sdns://')) {
      return 'sdns';
    }
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(parseable)) {
      parseable = `https://${parseable}`;
    }
    const u = new URL(parseable.replace(/^(tls|dot|tcp|udp):\/\//, 'https://'));
    return u.hostname || null;
  } catch {
    return null;
  }
}

const SECRETISH =
  /(token|profile[_-]?id|PERF_UPSTREAM_URL|\/dns-query|[a-z0-9]{26,32})/i;

export function assertNoSecrets(value: unknown, pathLabel = '$'): void {
  if (value == null) return;
  if (typeof value === 'string') {
    if (SECRETISH.test(value) && !/^(doh|admin)\.dns\.local$|^example(\.(com|org|net))?$|^blocked\.example$|^www\.example\.com$|^sdns$|^LAN$/.test(value)) {
      // Allow known synthetic domain names and hostnames; reject long opaque tokens / paths.
      if (/\/dns-query/i.test(value) || /https?:\/\/[^\s]+\/.+/.test(value)) {
        throw new Error(`Secret-like URL path leaked at ${pathLabel}`);
      }
      if (/^[a-z0-9]{26,32}$/i.test(value)) {
        throw new Error(`Secret-like token leaked at ${pathLabel}`);
      }
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((v, i) => assertNoSecrets(v, `${pathLabel}[${i}]`));
    return;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (/token|password|secret|upstream_url|profile_id/i.test(k) && typeof v === 'string' && v.length > 0) {
        throw new Error(`Forbidden secret field ${pathLabel}.${k}`);
      }
      assertNoSecrets(v, `${pathLabel}.${k}`);
    }
  }
}

export function meanRecord(records: Array<Record<string, number>>): Record<string, number> {
  const sums: Record<string, number> = {};
  const counts: Record<string, number> = {};
  for (const r of records) {
    for (const [k, v] of Object.entries(r)) {
      sums[k] = (sums[k] || 0) + v;
      counts[k] = (counts[k] || 0) + 1;
    }
  }
  const out: Record<string, number> = {};
  for (const k of Object.keys(sums)) {
    out[k] = Math.round((sums[k] / counts[k]) * 100) / 100;
  }
  return out;
}

export function ensureResultsDir(outDir: string, tag: string): string {
  const dir = path.resolve(outDir, tag);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

export function writeReport(outDir: string, tag: string, report: BenchmarkReport): string {
  assertNoSecrets(report);
  const dir = ensureResultsDir(outDir, tag);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const file = path.join(dir, `benchmark-${stamp}.json`);
  fs.writeFileSync(file, JSON.stringify(report, null, 2));
  const latest = path.join(dir, 'benchmark-latest.json');
  fs.writeFileSync(latest, JSON.stringify(report, null, 2));
  return file;
}

export function dnsHeaderId(raw: Uint8Array): number {
  return (raw[0] << 8) | raw[1];
}

export function dnsRcode(raw: Uint8Array): number {
  return raw.length >= 4 ? raw[3] & 0x0f : -1;
}

export function dnsQrOk(raw: Uint8Array): boolean {
  return raw.length >= 3 && (raw[2] & 0x80) !== 0;
}

export class ResourceTracker {
  private startCpu = process.cpuUsage();
  private startHr = process.hrtime.bigint();
  private peakRss = process.memoryUsage().rss;

  reset(): void {
    this.startCpu = process.cpuUsage();
    this.startHr = process.hrtime.bigint();
    this.peakRss = process.memoryUsage().rss;
  }

  sample(): void {
    const rss = process.memoryUsage().rss;
    if (rss > this.peakRss) this.peakRss = rss;
  }

  snapshot(): ResourceSnapshot {
    this.sample();
    const cpu = process.cpuUsage(this.startCpu);
    const elapsedNs = process.hrtime.bigint() - this.startHr;
    const windowMs = Number(elapsedNs) / 1e6;
    const windowUs = Number(elapsedNs) / 1e3;
    const mem = process.memoryUsage();
    return {
      rss_bytes: mem.rss,
      rss_peak_bytes: this.peakRss,
      heap_used_bytes: mem.heapUsed,
      cpu_user_us: cpu.user,
      cpu_system_us: cpu.system,
      cpu_user_pct: windowUs > 0 ? (cpu.user / windowUs) * 100 : null,
      cpu_system_pct: windowUs > 0 ? (cpu.system / windowUs) * 100 : null,
      sample_window_ms: windowMs,
    };
  }
}

export function coldDomain(i: number): string {
  return `perf-cold-${i}.${COLD_PARENT_DOMAIN}`;
}

export function parseArg(argv: string[], name: string, fallback?: string): string | undefined {
  const idx = argv.indexOf(name);
  if (idx >= 0 && argv[idx + 1]) return argv[idx + 1];
  const pref = `${name}=`;
  const hit = argv.find((a) => a.startsWith(pref));
  if (hit) return hit.slice(pref.length);
  return fallback;
}

export function parseArgList(argv: string[], name: string, fallback: number[]): number[] {
  const raw = parseArg(argv, name);
  if (!raw) return fallback;
  return raw.split(',').map((s) => Number(s.trim())).filter((n) => Number.isFinite(n) && n > 0);
}

export function hasFlag(argv: string[], name: string): boolean {
  return argv.includes(name);
}
