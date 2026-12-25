/**
 * Temporary SQLite DB with full real migrations + synthetic bound Access Point.
 */

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { initServerfullDb, NodeD1Database } from '../../src/serverfull/db';
import {
  BLOCKED_DOMAIN,
  COLD_PARENT_DOMAIN,
  DEFAULT_DNS_CACHE_SIZE,
  generateAccessToken,
  upstreamHostnameOnly,
} from './shared';

export interface SyntheticFixture {
  tempDir: string;
  dbPath: string;
  db: NodeD1Database;
  /** In-memory only — never write to reports/logs. */
  accessToken: string;
  profileId: string;
  accessPointId: string;
  userId: string;
  upstreamHostname: string | null;
}

export interface SeedOptions {
  tempDir?: string;
  upstreamUrl?: string | null;
  logRetentionDays?: number;
  skipLogOnPass?: false;
}

function placeholderUpstream(): string {
  // Safe public DoH hostname placeholder when PERF_UPSTREAM_URL is unset.
  // Local BLOCK / planted-cache smoke paths never fetch it.
  return 'https://dns.example/dns-query';
}

export async function createSyntheticFixture(opts: SeedOptions = {}): Promise<SyntheticFixture> {
  const tempDir = opts.tempDir ?? fs.mkdtempSync(path.join(os.tmpdir(), 'dns-perf-'));
  fs.mkdirSync(tempDir, { recursive: true });
  const dbPath = path.join(tempDir, 'perf.sqlite');

  const db = initServerfullDb(dbPath);
  const now = Math.floor(Date.now() / 1000);
  const userId = 'perfuser01';
  const profileId = 'perfpr';
  const accessPointId = 'perfap01xx';
  const accessToken = generateAccessToken(26);
  const upstream = (opts.upstreamUrl && opts.upstreamUrl.trim()) || placeholderUpstream();
  const retention = opts.logRetentionDays ?? 7;

  const settings = JSON.stringify({
    upstream: [upstream],
    default_policy: 'ALLOW',
    log_retention_days: retention,
    skip_log_on_pass: false,
    block_mode: 'NULL_IP',
    ecs: { enabled: false, use_client_ip: false },
  });

  await db
    .prepare(
      'INSERT INTO users (id, username, hashed_password, role, created_at, password_version, has_password) VALUES (?, ?, ?, ?, ?, ?, ?)'
    )
    .bind(userId, 'perf_admin', 'perf_dummy_hash', 'admin', now, 1, 1)
    .run();

  await db
    .prepare(
      'INSERT INTO profiles (id, name, settings, owner_id, profile_key, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    )
    .bind(profileId, 'Perf Profile', settings, userId, generateAccessToken(12), now, now)
    .run();

  await db
    .prepare(
      'INSERT INTO access_points (id, owner_id, profile_id, name, token, device_type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    )
    .bind(accessPointId, userId, profileId, 'Perf AP', accessToken, 'other_device', now, now)
    .run();

  // Exact BLOCK for local no-upstream scenario
  await db
    .prepare(
      'INSERT INTO rules (profile_id, type, pattern, record_type, include_subdomains, enabled) VALUES (?, ?, ?, ?, ?, ?)'
    )
    .bind(profileId, 'BLOCK', BLOCKED_DOMAIN, 'A', 0, 1)
    .run();

  // Subdomain BLOCK parent for cold unique names without upstream
  await db
    .prepare(
      'INSERT INTO rules (profile_id, type, pattern, record_type, include_subdomains, enabled) VALUES (?, ?, ?, ?, ?, ?)'
    )
    .bind(profileId, 'BLOCK', COLD_PARENT_DOMAIN, 'A', 1, 1)
    .run();

  return {
    tempDir,
    dbPath,
    db,
    accessToken,
    profileId,
    accessPointId,
    userId,
    upstreamHostname: upstreamHostnameOnly(upstream),
  };
}

export function cleanupSyntheticFixture(fixture: { tempDir: string; db?: NodeD1Database | null }): void {
  try {
    fixture.db?.close?.();
  } catch {
    /* ignore */
  }
  try {
    if (fixture.tempDir && fs.existsSync(fixture.tempDir)) {
      fs.rmSync(fixture.tempDir, { recursive: true, force: true });
    }
  } catch {
    /* ignore */
  }
}

export function resolveFixtureTlsPaths(repoRoot: string): { certPath: string; keyPath: string } {
  const certPath = path.join(repoRoot, 'test', 'fixtures', 'tls', 'test_cert.pem');
  const keyPath = path.join(repoRoot, 'test', 'fixtures', 'tls', 'test_key.pem');
  if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
    throw new Error('Missing test/fixtures/tls TLS fixtures');
  }
  return { certPath, keyPath };
}

export { DEFAULT_DNS_CACHE_SIZE };
