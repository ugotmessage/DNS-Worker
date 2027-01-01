/**
 * NextDNS multi-endpoint failover: legacy fingerprint, health, ordered switch/recovery,
 * quota threshold, cache invalidation, Telegram dedup. Synthetic fixtures only.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { NodeD1Database, runMigrations } from "../src/serverfull/db";
import { fingerprintClassifierConfig } from "../src/lib/domainDecisions/fingerprint";
import { resolveLiveDomainDecision, resetDomainDecisionInflightForTests } from "../src/lib/domainDecisions/engine";
import {
  setDomainDecisionProbeForTests,
  resetDomainDecisionProbeCounters,
  getDomainDecisionClassifierCallCount
} from "../src/lib/domainDecisions/probe";
import { observeDnsPacket } from "../src/lib/domainDecisions/observe";
import { DomainDecisionModel } from "../src/models/domainDecision";
import { NextDnsFailoverModel } from "../src/models/nextdnsFailover";
import { pipelineCache, setCachedDnsEntry, getCachedDnsEntry, computeDnsCacheKeySync } from "../src/pipeline/cache";
import { handleProfilesRequest } from "../src/api/profiles";
import { handleApiRouter } from "../src/router/api";
import { runNextDnsFailoverJobs } from "../src/lib/nextdnsFailover/jobs";
import { signJWT, importJwtSecret } from "../src/lib/jwt";
import { buildDNSQuery, buildResponse, buildResponseMulti } from "../src/utils/dns";
import { setFailoverNowForTests } from "../src/lib/nextdnsFailover/clock";
import { runEndpointHealthCheck } from "../src/lib/nextdnsFailover/health";
import { runProfileFailoverJob } from "../src/lib/nextdnsFailover/jobs";
import { selectActiveSource } from "../src/lib/nextdnsFailover/selector";
import { readFailoverSettings } from "../src/lib/nextdnsFailover/settings";
import { queueTelegramAlert, setTelegramTransportForTests, flushTelegramOutbox } from "../src/lib/nextdnsFailover/telegram";
import { validatePinnedNextDnsUrl } from "../src/lib/nextdnsFailover/hosts";
import type { Env, ExecutionContext, ProfileSettings, User } from "../src/types";

const PRIMARY = "https://dns.nextdns.io/aaa111";
const BACKUP = "https://dns.nextdns.io/bbb222";
const LEGACY = "https://dns.nextdns.io/abc123";
const JWT_SECRET = "nextdns_failover_test_secret_that_is_long_enough_123";
const BLOCK_HOST = "ads.health.test";
const ALLOW_HOST = "ok.health.test";

function packet(domain: string, type: string, value: string | null, rcode = 0): Uint8Array {
  const query = buildDNSQuery(domain, type);
  if (rcode !== 0 || value === null) return buildResponseMulti(query, [], rcode);
  return buildResponse(query, type, value, 60, 0);
}

function obs(domain: string, type: string, value: string | null, rcode = 0) {
  return observeDnsPacket(packet(domain, type, value, rcode));
}

function createDb() {
  const sqlite = new DatabaseSync(":memory:");
  runMigrations(sqlite, path.join(process.cwd(), "migrations"));
  return { sqlite, db: new NodeD1Database(sqlite) };
}

function baseSettings(extra: Partial<ProfileSettings> = {}): ProfileSettings {
  return {
    upstream: ["https://dns.example.test/dns-query"],
    ecs: { enabled: false, use_client_ip: false },
    log_retention_days: 0,
    default_policy: "ALLOW",
    block_mode: "NULL_IP",
    ...extra
  };
}

function failoverSettings(extra: Partial<NonNullable<ProfileSettings["domain_decisions"]>> = {}): ProfileSettings {
  return baseSettings({
    domain_decisions: {
      enabled: true,
      classifier_url: PRIMARY,
      learning_enabled: true,
      unknown_policy: "BLOCK",
      endpoints: [
        { id: "primary", name: "Home", url: PRIMARY, enabled: true, order: 0, account_group: "acct-a" },
        { id: "backup", name: "Spare", url: BACKUP, enabled: true, order: 1, account_group: "acct-b" }
      ],
      health: {
        expected_block_domain: BLOCK_HOST,
        expected_allow_domain: ALLOW_HOST,
        primary_interval_sec: 900,
        backup_interval_sec: 3600
      },
      quota: { auto_failover_on_threshold: false, alert_threshold: 0.8 },
      telegram: { enabled: true, chat_id: "12345" },
      ...extra
    }
  });
}

async function seedProfile(db: NodeD1Database, profileId: string, ownerId: string, settings: ProfileSettings) {
  const now = Math.floor(Date.now() / 1000);
  db.rawDb.prepare(
    "INSERT OR IGNORE INTO users (id, username, hashed_password, role, created_at) VALUES (?, ?, ?, ?, ?)"
  ).run(ownerId, ownerId, "hash", "user", now);
  await db.prepare(
    "INSERT INTO profiles (id, name, settings, owner_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).bind(profileId, profileId, JSON.stringify(settings), ownerId, now, now).run();
}

const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;

type ProbeMode = "healthy" | "primary-open" | "primary-timeout" | "both-timeout";

function installProbe(mode: ProbeMode) {
  setDomainDecisionProbeForTests(async (url, domain) => {
    if (mode === "both-timeout") return { ok: false, transportError: true, rcode: null, answers: [], truncated: false };
    if (mode === "primary-timeout" && url === PRIMARY) return { ok: false, transportError: true, rcode: null, answers: [], truncated: false };
    if (domain === BLOCK_HOST) {
      if (mode === "primary-open" && url === PRIMARY) return obs(domain, "A", "9.9.9.9");
      return obs(domain, "A", "0.0.0.0");
    }
    if (domain === ALLOW_HOST) return obs(domain, "A", "1.1.1.1");
    if (domain === "manual.block.test") return obs(domain, "A", "8.8.8.8");
    if (url === BACKUP && domain === "backup-allow.test") return obs(domain, "A", "2.2.2.2");
    if (url === PRIMARY && domain === "primary-block.test") return obs(domain, "A", "0.0.0.0");
    if (url === BACKUP && domain === "primary-block.test") return obs(domain, "A", "3.3.3.3");
    if (domain === "unknown.allow.test") return obs(domain, "A", "4.4.4.4");
    return obs(domain, "A", "5.5.5.5");
  });
}

async function markHealthy(db: NodeD1Database, profileId: string, settings: ProfileSettings) {
  const failover = readFailoverSettings(settings);
  for (const endpoint of failover.endpoints) {
    await runEndpointHealthCheck({ db, profileId, endpoint, health: failover.health! });
  }
}

async function main() {
  console.log(">>> nextdns failover tests");

  {
    const fp = await fingerprintClassifierConfig(LEGACY);
    const again = await fingerprintClassifierConfig(` ${LEGACY} `);
    assert.equal(fp, again);
    const settings = baseSettings({
      domain_decisions: { enabled: true, classifier_url: LEGACY, learning_enabled: true, unknown_policy: "BLOCK" }
    });
    const failover = readFailoverSettings(settings);
    assert.equal(failover.endpoints.length, 0);
    console.log("   ✓ legacy classifier fingerprint stays stable without endpoint config");
  }

  {
    assert.equal(validatePinnedNextDnsUrl("https://evil.example/dns-query").ok, false);
    assert.equal(validatePinnedNextDnsUrl(PRIMARY).ok, true);
    console.log("   ✓ new endpoints are pinned to NextDNS hosts");
  }

  const cronSrc = fs.readFileSync(path.join(process.cwd(), "src/cron.ts"), "utf8");
  assert.match(cronSrc, /runNextDnsFailoverJobs/);
  console.log("   ✓ periodic failover task is registered in normal cron runtime");

  const { db } = createDb();
  const legacySettings = baseSettings({
    domain_decisions: { enabled: true, classifier_url: LEGACY, learning_enabled: true, unknown_policy: "BLOCK" }
  });
  await seedProfile(db, "legacy", "userA", legacySettings);
  installProbe("healthy");
  resetDomainDecisionProbeCounters();
  const legacyLive = await resolveLiveDomainDecision({
    db, profileId: "legacy", settings: legacySettings, domain: "unknown.allow.test"
  });
  assert.equal(legacyLive?.action, "ALLOW");
  assert.ok(getDomainDecisionClassifierCallCount() > 0);
  console.log("   ✓ legacy single URL still classifies without health config");

  const settings = failoverSettings();
  await seedProfile(db, "profA", "userA", settings);
  await seedProfile(db, "profB", "userB", settings);

  {
    installProbe("healthy");
    resetDomainDecisionProbeCounters();
    resetDomainDecisionInflightForTests();
    const cold = await resolveLiveDomainDecision({
      db, profileId: "profA", settings, domain: "unknown.allow.test"
    });
    assert.equal(cold?.action, "BLOCK");
    const learned = await new DomainDecisionModel(db).getLearned(
      "profA",
      await fingerprintClassifierConfig(PRIMARY),
      "unknown.allow.test"
    );
    assert.equal(learned, null);
    console.log("   ✓ cold health does not learn ALLOW");
  }

  await markHealthy(db, "profA", settings);

  {
    installProbe("healthy");
    resetDomainDecisionProbeCounters();
    const model = new DomainDecisionModel(db);
    await model.upsertOverride("profA", "manual.block.test", "BLOCK");
    const live = await resolveLiveDomainDecision({
      db, profileId: "profA", settings, domain: "manual.block.test"
    });
    assert.equal(live?.action, "BLOCK");
    assert.equal(getDomainDecisionClassifierCallCount(), 0);
    console.log("   ✓ manual override does not query NextDNS");
  }

  {
    installProbe("healthy");
    const model = new DomainDecisionModel(db);
    const primaryFp = await fingerprintClassifierConfig(PRIMARY);
    await model.upsertLearned("profA", primaryFp, "primary-block.test", "BLOCK");
    const backupFp = await fingerprintClassifierConfig(BACKUP);
    await model.upsertLearned("profA", backupFp, "primary-block.test", "ALLOW");
    const live = await resolveLiveDomainDecision({
      db, profileId: "profA", settings, domain: "primary-block.test"
    });
    assert.equal(live?.action, "BLOCK");
    console.log("   ✓ known primary BLOCK is preserved and unrelated backup ALLOW is ignored");
  }

  {
    installProbe("primary-open");
    const result = await runEndpointHealthCheck({
      db, profileId: "profA", endpoint: readFailoverSettings(settings).endpoints[0], health: readFailoverSettings(settings).health!
    });
    assert.equal(result.status, "filter_failed");
    const live = await resolveLiveDomainDecision({
      db, profileId: "profA", settings, domain: "unknown.allow.test"
    });
    const primaryLearned = await new DomainDecisionModel(db).getLearned(
      "profA",
      await fingerprintClassifierConfig(PRIMARY),
      "unknown.allow.test"
    );
    assert.equal(primaryLearned, null);
    assert.equal(live?.action, "ALLOW");
    console.log("   ✓ expected-block leak pauses that source and does not learn ALLOW from it");
  }

  {
    installProbe("healthy");
    await markHealthy(db, "profA", settings);
    setFailoverNowForTests(Date.now() + 3_601_000);
    const expired = await resolveLiveDomainDecision({
      db, profileId: "profA", settings, domain: "fresh.allow.test"
    });
    assert.equal(expired?.action, "BLOCK");
    await markHealthy(db, "profA", settings);
    const refreshed = await resolveLiveDomainDecision({
      db, profileId: "profA", settings, domain: "fresh.allow.test"
    });
    assert.equal(refreshed?.action, "ALLOW");
    setFailoverNowForTests(null);
    console.log("   ✓ expired health blocks ALLOW learning until revalidated");
  }

  {
    installProbe("healthy");
    await markHealthy(db, "profA", settings);
    installProbe("primary-timeout");
    await runEndpointHealthCheck({
      db, profileId: "profA", endpoint: readFailoverSettings(settings).endpoints[0], health: readFailoverSettings(settings).health!
    });
    await runEndpointHealthCheck({
      db, profileId: "profA", endpoint: readFailoverSettings(settings).endpoints[0], health: readFailoverSettings(settings).health!
    });
    const selected = await selectActiveSource({
      db, profileId: "profA", failover: readFailoverSettings(settings), endpoints: readFailoverSettings(settings).endpoints, allowRetest: false
    });
    assert.equal(selected.endpoint?.id, "backup");
    const cacheKey = computeDnsCacheKeySync("profA", "stale.cache.test", "A", "v")!;
    setCachedDnsEntry(cacheKey, {
      profileId: "profA",
      answer: packet("stale.cache.test", "A", "1.2.3.4"),
      ttl: 60,
      action: "PASS",
      expiresAt: Date.now() + 60_000
    });
    await pipelineCache.clear("profA", false);
    assert.equal(getCachedDnsEntry(cacheKey), null);
    console.log("   ✓ ordered failover after consecutive primary timeouts and cache can be cleared");
  }

  {
    installProbe("healthy");
    await runEndpointHealthCheck({
      db, profileId: "profA", endpoint: readFailoverSettings(settings).endpoints[0], health: readFailoverSettings(settings).health!
    });
    let selected = await selectActiveSource({
      db, profileId: "profA", failover: readFailoverSettings(settings), endpoints: readFailoverSettings(settings).endpoints, allowRetest: false
    });
    assert.equal(selected.endpoint?.id, "backup");
    await runEndpointHealthCheck({
      db, profileId: "profA", endpoint: readFailoverSettings(settings).endpoints[0], health: readFailoverSettings(settings).health!
    });
    selected = await selectActiveSource({
      db, profileId: "profA", failover: readFailoverSettings(settings), endpoints: readFailoverSettings(settings).endpoints, allowRetest: false
    });
    assert.equal(selected.endpoint?.id, "primary");
    console.log("   ✓ primary recovers only after two consecutive healthy checks");
  }

  {
    const quotaSettings = failoverSettings({
      quota: {
        monthly_budget: 2,
        auto_failover_on_threshold: false,
        alert_threshold: 0.5
      }
    });
    await db.prepare("UPDATE profiles SET settings = ? WHERE id = ?").bind(JSON.stringify(quotaSettings), "profA").run();
    const now = Math.floor(Date.now() / 1000);
    db.rawDb.prepare("INSERT INTO nextdns_upstream_visits (profile_id, timestamp, id, upstream_url) VALUES (?, ?, ?, ?)").run("profA", now, 11, PRIMARY);
    db.rawDb.prepare("INSERT INTO nextdns_upstream_visits (profile_id, timestamp, id, upstream_url) VALUES (?, ?, ?, ?)").run("profA", now, 12, PRIMARY);
    await markHealthy(db, "profA", quotaSettings);
    const selected = await selectActiveSource({
      db, profileId: "profA", failover: readFailoverSettings(quotaSettings), endpoints: readFailoverSettings(quotaSettings).endpoints, allowRetest: false
    });
    assert.equal(selected.endpoint?.id, "primary");
    const switchedSettings = failoverSettings({
      quota: {
        monthly_budget: 2,
        auto_failover_on_threshold: true,
        designated_backup_id: "backup",
        alert_threshold: 0.5
      }
    });
    const switched = await selectActiveSource({
      db, profileId: "profA", failover: readFailoverSettings(switchedSettings), endpoints: readFailoverSettings(switchedSettings).endpoints, allowRetest: false
    });
    assert.equal(switched.endpoint?.id, "backup");
    console.log("   ✓ quota prediction defaults to alert-only; threshold failover is optional");
  }

  {
    const telegramCalls: string[] = [];
    setTelegramTransportForTests(async (_url, body) => {
      telegramCalls.push(body);
      return { ok: false, status: 500 };
    });
    await new NextDnsFailoverModel(db).setTelegramToken("profA", "123456:TESTTOKENVALUE");
    await queueTelegramAlert({ db, profileId: "profA", dedupKey: "health:primary:unavailable", message: "NextDNS source Home is now unavailable." });
    await queueTelegramAlert({ db, profileId: "profA", dedupKey: "health:primary:unavailable", message: "NextDNS source Home is now unavailable." });
    await flushTelegramOutbox(db, "profA");
    assert.equal(telegramCalls.length, 1);
    assert.equal(telegramCalls[0].includes("TESTTOKENVALUE"), false);
    assert.equal(telegramCalls[0].includes(PRIMARY), false);
    assert.equal(telegramCalls[0].includes(BLOCK_HOST), false);
    setFailoverNowForTests(Date.now() + 120_000);
    setTelegramTransportForTests(async () => ({ ok: true, status: 200 }));
    await flushTelegramOutbox(db, "profA");
    setFailoverNowForTests(null);
    const again: string[] = [];
    setTelegramTransportForTests(async (_url, body) => {
      again.push(body);
      return { ok: true, status: 200 };
    });
    await queueTelegramAlert({ db, profileId: "profA", dedupKey: "health:primary:unavailable", message: "NextDNS source Home is now unavailable." });
    await flushTelegramOutbox(db, "profA");
    assert.equal(again.length, 0);
    console.log("   ✓ Telegram alerts dedupe, retry in background, and omit secrets");
  }

  {
    const env = { DB: db, ASSETS: null, JWT_SECRET } as unknown as Env;
    const unauth = await handleApiRouter(
      new Request("https://admin.example.test/api/profiles/profA/nextdns-failover"),
      new URL("https://admin.example.test/api/profiles/profA/nextdns-failover"),
      env, ctx, { isServerfull: false, dbService: "D1", nonce: "n" }
    );
    assert.equal(unauth.response.status, 401);
    const other: User = { id: "userB", username: "userB", role: "user" };
    const denied = await handleProfilesRequest(
      new Request("https://admin.example.test/api/profiles/profA/nextdns-failover"),
      env, other, ctx
    );
    assert.equal(denied.status, 404);
    const now = Math.floor(Date.now() / 1000);
    db.rawDb.prepare(
      "INSERT INTO sessions (id, user_id, expires_at, created_at, last_active_at, is_paused) VALUES (?, ?, ?, ?, ?, 0)"
    ).run("sessA", "userA", now + 3600, now, now);
    const token = await signJWT({ userId: "userA", role: "user", sessionId: "sessA", exp: now + 3600 }, await importJwtSecret(JWT_SECRET));
    const csrf = await handleApiRouter(
      new Request("https://admin.example.test/api/profiles/profA/nextdns-failover", {
        method: "PATCH",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ endpoints: [] })
      }),
      new URL("https://admin.example.test/api/profiles/profA/nextdns-failover"),
      env, ctx, { isServerfull: false, dbService: "D1", nonce: "n" }
    );
    assert.equal(csrf.response.status, 403);

    db.rawDb.prepare(
      "INSERT INTO sessions (id, user_id, expires_at, created_at, last_active_at, is_paused) VALUES (?, ?, ?, ?, ?, 0)"
    ).run("sessCsrf", "userA", now + 3600, now, now);
    const okToken = await signJWT({ userId: "userA", role: "user", sessionId: "sessCsrf", exp: now + 3600 }, await importJwtSecret(JWT_SECRET));
    const getRes = await handleApiRouter(
      new Request("https://admin.example.test/api/profiles/profA/nextdns-failover", {
        headers: { Authorization: `Bearer ${okToken}` }
      }),
      new URL("https://admin.example.test/api/profiles/profA/nextdns-failover"),
      env, ctx, { isServerfull: false, dbService: "D1", nonce: "n" }
    );
    const payload = await getRes.response.json() as { telegram?: { token_configured?: boolean; bot_token?: string } };
    assert.equal(getRes.response.status, 200);
    assert.equal(payload.telegram?.token_configured, true);
    assert.equal(payload.telegram?.bot_token, undefined);
    console.log("   ✓ failover API stays owner-only, CSRF-protected, and hides the bot token");
  }

  {
    installProbe("healthy");
    await db.prepare("UPDATE profiles SET settings = ? WHERE id = ?").bind(JSON.stringify(settings), "profA").run();
    await markHealthy(db, "profA", settings);
    const env = { DB: db, ASSETS: null, JWT_SECRET } as unknown as Env;
    await runNextDnsFailoverJobs(env);
    const health = await new NextDnsFailoverModel(db).listHealth("profA");
    assert.ok(health.length >= 1);
    await runProfileFailoverJob(env, "profA", settings);
    console.log("   ✓ scheduled runtime executes health jobs with mocked probes");
  }

  setDomainDecisionProbeForTests(null);
  setTelegramTransportForTests(null);
  setFailoverNowForTests(null);
  await pipelineCache.clear("profA", false);
  console.log("PASS nextdns failover");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
