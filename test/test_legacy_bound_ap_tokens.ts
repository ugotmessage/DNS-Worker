/**
 * Grandfathered bound Access Point legacy tokens: routing, snapshot auth, isolation, logs, TTL.
 * Compatible with Node.js (tsx) and Bun. Uses synthetic local SQLite only.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { classifyHybridRequest, hybridOrigins, LEGACY_ACCESS_KEY_REGEX, STRONG_ACCESS_KEY_REGEX } from "../src/router/hybrid";
import { assertSecureServerConfiguration } from "../src/serverfull/security";
import { initNodeGlobals } from "../src/serverfull/cache";
import { initServerfullDb, NodeD1Database } from "../src/serverfull/db";
import { handleDoHRequest } from "../src/api/doh";
import { ProfileModel } from "../src/models/profile";
import { buildDNSQuery, buildResponseMulti, parseDNSAnswer } from "../src/utils/dns";
import { buildDnsQueryVariantKey, computeDnsCacheKey, setCachedDnsEntry, dnsCache } from "../src/pipeline/cache";
import { flushLogBatch, invalidateProfileLogKeyCache } from "../src/pipeline/logBatcher";
import { splitSqlStatements } from "../src/lib/turso/sql";
import { createSyntheticFixture, cleanupSyntheticFixture } from "../scripts/research/synthetic_db";

const MIGRATION_FILE = "0086_grandfather_legacy_bound_ap_tokens.sql";
const QUERY = "AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE";
const DOH_ENV = { PUBLIC_DOH_ORIGIN: "https://dns.example.com", ADMIN_WEB_ORIGIN: "https://admin.example.com" };

const LEGACY_TOKEN = "oldtok12ab";
const LEGACY_TOKEN_5 = "abcde";
const STRONG_TOKEN = "S".repeat(26);
const PROFILE_KEY_ONLY = "profkey12";
const UNKNOWN_SHORT = "nosuch12";
const NEW_SHORT = "newtok12";
const OTHER_PROFILE_ID = "altprof01";

function req(url: string, init?: RequestInit): Request {
  return new Request(url, init);
}

function listMigrationFiles(dir: string): string[] {
  return fs.readdirSync(dir).filter((name) => name.endsWith(".sql")).sort();
}

async function applyMigrationFiles(db: NodeD1Database, dir: string, files: string[]): Promise<void> {
  for (const file of files) {
    const sql = fs.readFileSync(path.join(dir, file), "utf8");
    await db.exec(sql);
  }
}

async function seedLegacyBoundFixture(db: NodeD1Database): Promise<void> {
  const now = 1_700_000_000;
  await db.prepare("INSERT INTO users (id, username, hashed_password, role, created_at, password_version, has_password) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind("legacyuser", "legacy_admin", "dummy_hash", "admin", now, 1, 1).run();
  const settings = JSON.stringify({
    upstream: ["https://dns.example/dns-query"],
    default_policy: "ALLOW",
    log_retention_days: 7,
    skip_log_on_pass: false,
    block_mode: "NULL_IP",
    ecs: { enabled: false, use_client_ip: false },
  });
  const blockSettings = JSON.stringify({
    upstream: ["https://dns.example/dns-query"],
    default_policy: "BLOCK",
    log_retention_days: 7,
    block_mode: "NULL_IP",
    ecs: { enabled: false, use_client_ip: false },
  });
  await db.prepare("INSERT INTO profiles (id, name, settings, owner_id, profile_key, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind("legacyprof", "Legacy Profile", settings, "legacyuser", PROFILE_KEY_ONLY, now, now).run();
  await db.prepare("INSERT INTO profiles (id, name, settings, owner_id, profile_key, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(OTHER_PROFILE_ID, "Alternate Profile", blockSettings, "legacyuser", "Z".repeat(26), now, now).run();
  await db.prepare("INSERT INTO access_points (id, owner_id, profile_id, name, token, device_type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    .bind("legacyapbound", "legacyuser", "legacyprof", "Bound legacy AP", LEGACY_TOKEN, "other_device", now, now).run();
  await db.prepare("INSERT INTO access_points (id, owner_id, profile_id, name, token, device_type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    .bind("legacyap5", "legacyuser", "legacyprof", "Five char AP", LEGACY_TOKEN_5, "other_device", now, now + 1).run();
  await db.prepare("INSERT INTO access_points (id, owner_id, profile_id, name, token, device_type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    .bind("legacyapunbound", "legacyuser", null, "Unbound legacy AP", "unbound12x", "other_device", now, now).run();
  await db.prepare("INSERT INTO access_points (id, owner_id, profile_id, name, token, device_type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    .bind("strongap01", "legacyuser", "legacyprof", "Strong AP", STRONG_TOKEN, "other_device", now, now).run();
}

function dohContext(): { waitUntil(p: Promise<unknown>): void; passThroughOnException(): void } {
  return { waitUntil: (p) => { p.catch(() => {}); }, passThroughOnException() {} };
}

async function queryToken(db: NodeD1Database, token: string, domain = "cached.example.com"): Promise<Response> {
  const env: any = { DB: db, DATABASE_SERVICE: "File", JWT_SECRET: "synthetic", DNS_CACHE_SIZE: "20000" };
  const request = new Request("https://dns.example.com/" + token, {
    method: "POST",
    headers: { "content-type": "application/dns-message", "CF-Connecting-IP": "127.0.0.1" },
    body: buildDNSQuery(domain, "A") as any,
  });
  return handleDoHRequest(request, env, dohContext() as any, token, true);
}

function testRoutingAndStartupGates(): void {
  const cfg = hybridOrigins(DOH_ENV)!;
  assert.equal(cfg.allowLegacy, false);
  assert.equal(classifyHybridRequest(req(cfg.doh + "/" + STRONG_TOKEN + "?dns=" + QUERY), cfg), "public-doh");
  assert.equal(classifyHybridRequest(req(cfg.doh + "/" + LEGACY_TOKEN + "?dns=" + QUERY), cfg), "public-doh");
  assert.equal(classifyHybridRequest(req(cfg.doh + "/" + LEGACY_TOKEN_5 + "?dns=" + QUERY), cfg), "public-doh");
  assert.equal(classifyHybridRequest(req(cfg.doh + "/" + LEGACY_TOKEN, {
    method: "POST",
    headers: { "Content-Type": "application/dns-message" },
    body: "test",
  }), cfg), "public-doh");
  assert.equal(classifyHybridRequest(req(cfg.doh + "/abc?dns=" + QUERY), cfg), "reject", "tokens shorter than 5 remain rejected");
  assert.equal(classifyHybridRequest(req(cfg.doh + "/" + "m".repeat(13) + "?dns=" + QUERY), cfg), "reject", "13-25 char keys remain rejected");
  assert.equal(classifyHybridRequest(req(cfg.admin + "/" + LEGACY_TOKEN + "?dns=" + QUERY), cfg), "reject");
  assert.equal(classifyHybridRequest(req(cfg.admin + "/api/auth/config"), cfg), "admin");
  assert.equal(classifyHybridRequest(req(cfg.doh + "/" + LEGACY_TOKEN + "?dns=" + QUERY), { ...cfg, allowLegacy: true }), "reject");
  assert.throws(() => hybridOrigins({ ...DOH_ENV, HYBRID_ALLOW_LEGACY_TOKENS: "true" }));
  assert.throws(() => assertSecureServerConfiguration({
    ...DOH_ENV,
    CF_ACCESS_TEAM_DOMAIN: "example.cloudflareaccess.com",
    CF_ACCESS_AUD: "a".repeat(64),
    HYBRID_ALLOW_LEGACY_TOKENS: "true",
  } as any));
  assert.doesNotThrow(() => assertSecureServerConfiguration({
    ...DOH_ENV,
    CF_ACCESS_TEAM_DOMAIN: "example.cloudflareaccess.com",
    CF_ACCESS_AUD: "a".repeat(64),
  } as any));
  assert.equal(LEGACY_ACCESS_KEY_REGEX.test(LEGACY_TOKEN), true);
  assert.equal(STRONG_ACCESS_KEY_REGEX.test(LEGACY_TOKEN), false);
}

async function testGrandfatherAuthLogsAndTtl(): Promise<void> {
  initNodeGlobals();
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "dns-legacy-ap-"));
  const dbPath = path.join(tempDir, "legacy.sqlite");
  const migrationsDir = path.join(process.cwd(), "migrations");
  const db = initServerfullDb(dbPath, process.cwd(), true);
  const originalFetch = globalThis.fetch;
  let outbound = 0;
  globalThis.fetch = (async () => {
    outbound += 1;
    throw new Error("Unexpected outbound request in offline legacy-token test");
  }) as any;

  try {
    const files = listMigrationFiles(migrationsDir);
    assert.ok(files.includes(MIGRATION_FILE), "compat migration must be present");
    const prior = files.filter((file) => file < MIGRATION_FILE);
    await applyMigrationFiles(db, migrationsDir, prior);
    await seedLegacyBoundFixture(db);

    const migrationSql = fs.readFileSync(path.join(migrationsDir, MIGRATION_FILE), "utf8");
    const statements = splitSqlStatements(migrationSql);


    await db.exec(migrationSql);
    await applyMigrationFiles(db, migrationsDir, files.filter((file) => file > MIGRATION_FILE));
    const snap = await db.prepare("SELECT access_point_id, token, profile_id, owner_id FROM legacy_bound_ap_tokens ORDER BY access_point_id").all<any>();
    const snapIds = (snap.results || []).map((row) => row.access_point_id).sort();
    assert.deepEqual(snapIds, ["legacyap5", "legacyapbound"]);
    const seal = await db.prepare("SELECT row_count FROM legacy_bound_ap_token_seal WHERE id = 1").first<{ row_count: number }>();
    assert.equal(seal?.row_count, 2);

    const model = new ProfileModel(db as any);
    assert.equal((await model.findBoundAccessPointByToken(LEGACY_TOKEN))?.access_point_id, "legacyapbound");
    assert.equal((await model.findBoundAccessPointByToken(LEGACY_TOKEN_5))?.id, "legacyprof");
    assert.equal((await model.findBoundAccessPointByToken(STRONG_TOKEN))?.access_point_id, "strongap01");
    assert.equal(await model.findBoundAccessPointByToken(UNKNOWN_SHORT), null);
    assert.equal(await model.findBoundAccessPointByToken(PROFILE_KEY_ONLY), null, "profile_key must not authorize public DoH");
    assert.equal(await model.findBoundAccessPointByToken("unbound12x"), null);

    const domain = "cached.example.com";
    const makeReq = () => new Request("https://dns.example.com/" + LEGACY_TOKEN, {
      method: "POST",
      headers: { "content-type": "application/dns-message", "CF-Connecting-IP": "127.0.0.1" },
      body: buildDNSQuery(domain, "A") as any,
    });
    const seedQuery = buildDNSQuery(domain, "A");
    const cacheKey = await computeDnsCacheKey("legacyprof", domain, "A", buildDnsQueryVariantKey(makeReq(), seedQuery));
    const answer = buildResponseMulti(seedQuery, [
      { type: "A", value: "203.0.113.10", ttl: 60 },
      { name: "alias.example.com", type: "CNAME", value: domain, ttl: 600 },
    ]);
    setCachedDnsEntry(cacheKey, {
      profileId: "legacyprof",
      answer,
      ttl: 60,
      action: "PASS",
      expiresAt: Date.now() + 60000,
      cachedAt: Date.now() - 2100,
    } as any);

    for (let i = 0; i < 3; i++) {
      const response = await queryToken(db, LEGACY_TOKEN);
      assert.equal(response.status, 200, "grandfathered bound legacy token must resolve");
      const bytes = new Uint8Array(await response.arrayBuffer());
      const parsed = parseDNSAnswer(bytes);
      assert.ok(parsed[0].ttl <= 58, "wire TTL must age");
      assert.ok(parsed[1].ttl > 500, "longer RR keeps its own TTL");
    }
    await new Promise((resolve) => setTimeout(resolve, 80));
    await flushLogBatch({ DB: db, DATABASE_SERVICE: "File" } as any);
    const logCount = await db.prepare("SELECT COUNT(*) AS c FROM logs WHERE profile_id = ? AND access_point_id = ?")
      .bind("legacyprof", "legacyapbound").first<{ c: number }>();
    assert.equal(logCount?.c, 3, "each grandfathered cache-hit query must persist a fresh log");

    assert.equal((await queryToken(db, UNKNOWN_SHORT)).status, 404);
    assert.equal((await queryToken(db, PROFILE_KEY_ONLY)).status, 404, "legacy profile_key fallback is not allowed");
    assert.equal((await queryToken(db, "unbound12x")).status, 404);
    assert.equal((await queryToken(db, STRONG_TOKEN)).status, 200, "strong tokens remain authorized without grandfather rows");

    await db.prepare("UPDATE access_points SET name = ?, device_type = ?, updated_at = updated_at + 1 WHERE id = ?").bind("Renamed device", "phone", "legacyapbound").run();
    assert.equal((await queryToken(db, LEGACY_TOKEN)).status, 200, "metadata-only edits preserve installed profiles");
    await db.prepare("UPDATE access_points SET profile_id = NULL, updated_at = updated_at + 10 WHERE id = ?").bind("legacyapbound").run();
    assert.equal((await queryToken(db, LEGACY_TOKEN)).status, 404, "unbound grandfathered AP must fail immediately");
    await db.prepare("UPDATE access_points SET profile_id = ?, updated_at = updated_at + 10 WHERE id = ?").bind("legacyprof", "legacyapbound").run();
    assert.equal((await queryToken(db, LEGACY_TOKEN)).status, 404, "rebinding a grandfathered AP must not restore eligibility");

    await db.prepare("UPDATE access_points SET profile_id = ?, token = ?, updated_at = ? WHERE id = ?")
      .bind("legacyprof", LEGACY_TOKEN, 1_700_000_000, "legacyapbound").run();
    assert.equal((await queryToken(db, LEGACY_TOKEN)).status, 404, "restoring a revoked identity cannot restore eligibility");

    await db.prepare("UPDATE access_points SET profile_id = ?, updated_at = updated_at + 11 WHERE id = ?").bind(OTHER_PROFILE_ID, "legacyapbound").run();
    assert.equal((await queryToken(db, LEGACY_TOKEN)).status, 404, "rebinding to another profile must fail");
    await db.prepare("UPDATE access_points SET profile_id = ?, token = ?, updated_at = ? WHERE id = ?")
      .bind("legacyprof", LEGACY_TOKEN, 1_700_000_000, "legacyapbound").run();

    await db.prepare("UPDATE access_points SET token = ?, updated_at = updated_at + 12 WHERE id = ?").bind("mutated12x", "legacyapbound").run();
    assert.equal((await queryToken(db, LEGACY_TOKEN)).status, 404, "original snapshot token is revoked after mutation");
    assert.equal((await queryToken(db, "mutated12x")).status, 404, "manually changed short tokens are not grandfathered");
    await db.prepare("UPDATE access_points SET token = ?, updated_at = ? WHERE id = ?").bind(LEGACY_TOKEN, 1_700_000_000, "legacyapbound").run();
    assert.equal((await queryToken(db, LEGACY_TOKEN)).status, 404);

    await db.prepare("DELETE FROM access_points WHERE id = ?").bind("legacyapbound").run();
    assert.equal((await queryToken(db, LEGACY_TOKEN)).status, 404, "revoked/deleted AP must fail");
    await db.prepare("INSERT INTO access_points (id, owner_id, profile_id, name, token, device_type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .bind("legacyapbound", "legacyuser", "legacyprof", "Bound legacy AP", LEGACY_TOKEN, "other_device", 1_700_000_000, 1_700_000_000).run();
    assert.equal((await queryToken(db, LEGACY_TOKEN)).status, 404);

    const now = 1_800_000_000;
    await db.prepare("INSERT INTO access_points (id, owner_id, profile_id, name, token, device_type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .bind("newshortap", "legacyuser", "legacyprof", "New short AP", NEW_SHORT, "other_device", now, now).run();
    assert.equal((await queryToken(db, NEW_SHORT)).status, 404, "newly created short tokens after migration must fail");

    await db.exec(migrationSql);
    const snapAfterRerun = await db.prepare("SELECT COUNT(*) AS c FROM legacy_bound_ap_tokens").first<{ c: number }>();
    assert.equal(snapAfterRerun?.c, 1, "rerunning the sealed snapshot must not admit new rows");
    assert.equal((await queryToken(db, NEW_SHORT)).status, 404, "migration rerun must not grandfather post-snapshot tokens");
    assert.equal((await queryToken(db, LEGACY_TOKEN)).status, 404, "sealed rerun cannot resurrect revoked tokens");

    assert.equal((await queryToken(db, LEGACY_TOKEN, "cached.example.com")).status, 404);
    const reboundPolicy = await queryToken(db, LEGACY_TOKEN_5);
    assert.equal(reboundPolicy.status, 200);

    assert.equal(outbound, 0, "denied legacy tokens must not fail-open to the network");
    await new Promise((resolve) => setTimeout(resolve, 50));
  } finally {
    globalThis.fetch = originalFetch;
    dnsCache.clear();
    invalidateProfileLogKeyCache("legacyprof");
    try { db.close?.(); } catch { /* ignore */ }
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

async function testFreshDbAuthOnStrongFixture(): Promise<void> {
  initNodeGlobals();
  const fixture = await createSyntheticFixture();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => {
    throw new Error("Unexpected outbound request in offline strong-token freshness test");
  }) as any;
  try {
    const first = await queryToken(fixture.db, fixture.accessToken, "blocked.example");
    assert.equal(first.status, 200);
    await fixture.db.prepare("UPDATE access_points SET profile_id = NULL WHERE id = ?").bind(fixture.accessPointId).run();
    const unbound = await queryToken(fixture.db, fixture.accessToken, "blocked.example");
    assert.equal(unbound.status, 404, "every query must re-read live AP binding");
  } finally {
    globalThis.fetch = originalFetch;
    cleanupSyntheticFixture(fixture);
  }
}

async function main(): Promise<void> {
  testRoutingAndStartupGates();
  await testGrandfatherAuthLogsAndTtl();
  await testFreshDbAuthOnStrongFixture();
  console.log("Grandfathered legacy bound Access Point token tests passed");
}

main().then(() => process.exit(0)).catch((error) => {
  console.error(error);
  process.exit(1);
});
