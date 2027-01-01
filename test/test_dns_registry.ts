/**
 * Account-level DNS registry: normalization, legacy migration dedupe +
 * idempotence, cross-owner isolation, delete protection, reference
 * validation, and allow-resolver failover. Synthetic fixtures only.
 */
import assert from "node:assert/strict";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { NodeD1Database, runMigrations } from "../src/serverfull/db";
import {
  BUILTIN_CLOUDFLARE_ID,
  BUILTIN_GOOGLE_ID,
  defaultDnsName,
  effectiveCheckIntervalSec,
  maskedDnsUrl,
  normalizeDnsUrl,
  readDnsRefs,
  sanitizeCheckIntervalSec,
  validateDnsUrl
} from "../src/lib/dnsRegistry/core";
import { profileEndpointIntervalSec, runProfileFailoverJob, runRegistryHealthJobs } from "../src/lib/nextdnsFailover/jobs";
import { NextDnsFailoverModel } from "../src/models/nextdnsFailover";
import {
  migrateOwnerToRegistry,
  referencesForEntry,
  syncOwnerProfiles,
  validateDnsRefs
} from "../src/lib/dnsRegistry/sync";
import { DnsRegistryModel } from "../src/models/dnsRegistry";
import { handleDnsRegistryRequest } from "../src/api/account/dns_registry";
import {
  allowResolverCandidates,
  resolveAllowWithFailover,
  setDomainDecisionAllowResolverForTests
} from "../src/pipeline/decision";
import { setDomainDecisionProbeForTests } from "../src/lib/domainDecisions/probe";
import { emptyObservation, observeDnsPacket } from "../src/lib/domainDecisions/observe";
import { runRegistryHealthCheck } from "../src/lib/dnsRegistry/health";
import { fingerprintClassifierConfig } from "../src/lib/domainDecisions/fingerprint";
import { buildDNSQuery, buildResponse, buildResponseMulti } from "../src/utils/dns";
import type { Env, ExecutionContext, ProfileSettings, ResolutionResult, User } from "../src/types";

const TEACHER = "https://dns.nextdns.io/aaa111";
const TEACHER2 = "https://dns.nextdns.io/bbb222";
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;

function createDb() {
  const sqlite = new DatabaseSync(":memory:");
  runMigrations(sqlite, path.join(process.cwd(), "migrations"));
  return { sqlite, db: new NodeD1Database(sqlite) };
}

function legacySettings(): ProfileSettings {
  return {
    upstream: ["https://cloudflare-dns.com/dns-query"],
    ecs: { enabled: false, use_client_ip: false },
    log_retention_days: 0,
    default_policy: "ALLOW",
    domain_decisions: {
      enabled: true,
      classifier_url: TEACHER,
      learning_enabled: true,
      unknown_policy: "BLOCK",
      endpoints: [
        { id: "primary", name: "Home", url: TEACHER, enabled: true, order: 0, account_group: "acct-a" },
        { id: "backup", name: "Spare", url: TEACHER2, enabled: false, order: 1, account_group: "acct-a" }
      ],
      health: {
        expected_block_domain: "ads.health.test",
        expected_allow_domain: "ok.health.test",
        primary_interval_sec: 900,
        backup_interval_sec: 3600
      },
      quota: { monthly_budget: 300000, auto_failover_on_threshold: true, designated_backup_id: "backup", alert_threshold: 0.8 },
      telegram: { enabled: true, chat_id: "12345" }
    }
  };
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

async function profileSettings(db: NodeD1Database, profileId: string): Promise<ProfileSettings> {
  const row = await db.prepare("SELECT settings FROM profiles WHERE id = ?")
    .bind(profileId).first<{ settings: string }>();
  return JSON.parse(row!.settings) as ProfileSettings;
}

function packet(domain: string, rcode = 0): Uint8Array {
  const query = buildDNSQuery(domain, "A");
  if (rcode !== 0) return buildResponseMulti(query, [], rcode);
  return buildResponse(query, "A", "1.2.3.4", 60, 0);
}

async function main() {
  console.log(">>> dns registry tests");

  // Normalization / kinds / masking
  assert.equal(normalizeDnsUrl("aaa111"), TEACHER);
  assert.equal(normalizeDnsUrl("https://DNS.NEXTDNS.IO/aaa111/"), TEACHER);
  assert.equal(normalizeDnsUrl("1.1.1.1"), "tcp://1.1.1.1");
  assert.equal(normalizeDnsUrl("tls://DNS.Quad9.net/"), "tls://dns.quad9.net");
  assert.equal(normalizeDnsUrl("not a url"), "");
  assert.equal(validateDnsUrl("https://127.0.0.1/dns-query").ok, false);
  assert.equal(defaultDnsName(TEACHER), "NextDNS aaa111");
  assert.equal(maskedDnsUrl(TEACHER), "dns.nextdns.io/••••a111");

  const { db, sqlite } = createDb();
  // Migration 0094 is tracked, so re-running migrations is a no-op.
  runMigrations(sqlite, path.join(process.cwd(), "migrations"));
  const registryColumns = sqlite.prepare("PRAGMA table_info(dns_registry)").all() as Array<{ name: string }>;
  assert.ok(registryColumns.some((c) => c.name === "check_interval_sec"));
  await seedProfile(db, "p1", "owner-a", legacySettings());
  await seedProfile(db, "p2", "owner-a", legacySettings());
  await seedProfile(db, "p3", "owner-b", legacySettings());
  await db.prepare(
    "INSERT INTO nextdns_telegram_secrets (profile_id, bot_token, updated_at) VALUES (?, ?, ?)"
  ).bind("p1", "123456:test-token-value", Math.floor(Date.now() / 1000)).run();

  // Migration dedupes the same URLs across profiles; upstream that matches
  // a built-in becomes a builtin reference instead of a registry row.
  const first = await migrateOwnerToRegistry(db, "owner-a");
  assert.equal(first.profiles, 2);
  assert.equal(first.entries, 2, "two NextDNS entries, Cloudflare upstream is builtin");
  const model = new DnsRegistryModel(db);
  const entries = await model.listByOwner("owner-a");
  assert.deepEqual(entries.map((e) => e.url).sort(), [TEACHER, TEACHER2].sort());
  assert.ok(entries.every((e) => e.kind === "nextdns"));

  const s1 = await profileSettings(db, "p1");
  const refs = readDnsRefs(s1)!;
  assert.equal(refs.teacher_ids.length, 2);
  assert.equal(refs.disabled_teacher_ids?.length, 1, "disabled endpoint preserved per profile");
  assert.deepEqual(refs.allow_resolver_ids, [BUILTIN_GOOGLE_ID, BUILTIN_CLOUDFLARE_ID]);
  assert.equal(refs.upstream_id, BUILTIN_CLOUDFLARE_ID);
  // Materialized legacy fields stay in sync for the existing engine.
  assert.equal(s1.domain_decisions?.classifier_url, TEACHER);
  assert.equal(s1.domain_decisions?.endpoints?.length, 2);
  assert.equal(s1.domain_decisions?.endpoints?.[1].enabled, false);
  assert.deepEqual(s1.allow_resolvers, [
    "https://dns.google/dns-query",
    "https://cloudflare-dns.com/dns-query"
  ]);
  // Group policy + Telegram lifted to account level, designated backup remapped.
  const groups = await model.listGroups("owner-a");
  assert.equal(groups.length, 1);
  assert.equal(groups[0].health_block_domain, "ads.health.test");
  assert.equal(groups[0].monthly_budget, 300000);
  assert.ok(refs.teacher_ids.includes(groups[0].designated_backup_id!));
  const telegram = await model.getTelegram("owner-a");
  assert.equal(telegram?.enabled, true);
  assert.equal(telegram?.chat_id, "12345");
  assert.equal(telegram?.has_token, true);

  // Idempotent re-run: no duplicate entries, references stable.
  const second = await migrateOwnerToRegistry(db, "owner-a");
  assert.equal(second.entries, 2);
  const s1Again = await profileSettings(db, "p1");
  assert.deepEqual(readDnsRefs(s1Again), refs);

  // Cross-owner isolation: owner-b has nothing until migrated, and cannot
  // reference owner-a's entries.
  assert.equal((await model.listByOwner("owner-b")).length, 0);
  const cross = await validateDnsRefs(db, "owner-b", {
    teacher_ids: [refs.teacher_ids[0]],
    allow_resolver_ids: [BUILTIN_GOOGLE_ID]
  });
  assert.equal(cross.ok, false);

  // Reference validation rules.
  const teacherAsAllow = await validateDnsRefs(db, "owner-a", {
    teacher_ids: [],
    allow_resolver_ids: [refs.teacher_ids[0]]
  });
  assert.deepEqual(teacherAsAllow, { ok: false, error: "allow_resolver_must_not_be_nextdns" });
  const builtinAsTeacher = await validateDnsRefs(db, "owner-a", {
    teacher_ids: [BUILTIN_GOOGLE_ID],
    allow_resolver_ids: [BUILTIN_GOOGLE_ID]
  });
  assert.deepEqual(builtinAsTeacher, { ok: false, error: "teacher_must_be_nextdns" });

  // Delete protection via API: referenced entry -> 409 with references.
  const env = { DB: db } as unknown as Env;
  const userA = { id: "owner-a", role: "user" } as unknown as User;
  const teacherId = refs.teacher_ids[0];
  const references = await referencesForEntry(db, "owner-a", teacherId, TEACHER);
  assert.equal(references.length, 2);
  const deleteRes = await handleDnsRegistryRequest(
    new Request(`https://example.test/api/account/dns-registry/${teacherId}`, { method: "DELETE" }),
    env, userA, ["api", "account", "dns-registry", teacherId], ctx
  );
  assert.equal(deleteRes.status, 409);
  const deleteBody = await deleteRes.json() as { references: unknown[] };
  assert.equal(deleteBody.references.length, 2);

  // Add-by-paste: bare NextDNS id, immediate check via probe override.
  setDomainDecisionProbeForTests(async (url, domain) => {
    if (domain === "example.com") return observeDnsPacket(packet(domain));
    return observeDnsPacket(packet(domain, 3));
  });
  const addRes = await handleDnsRegistryRequest(
    new Request("https://example.test/api/account/dns-registry", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "ccc333" })
    }),
    env, userA, ["api", "account", "dns-registry"], ctx
  );
  assert.equal(addRes.status, 201);
  const addBody = await addRes.json() as { entry: { name: string; kind: string; health_status: string; masked_url: string } };
  assert.equal(addBody.entry.name, "NextDNS ccc333");
  assert.equal(addBody.entry.kind, "nextdns");
  assert.equal(addBody.entry.health_status, "reachable");
  assert.equal(addBody.entry.masked_url, "dns.nextdns.io/••••c333");
  // Re-adding the same URL returns the existing entry.
  const reAddRes = await handleDnsRegistryRequest(
    new Request("https://example.test/api/account/dns-registry", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "https://dns.nextdns.io/ccc333" })
    }),
    env, userA, ["api", "account", "dns-registry"], ctx
  );
  assert.equal(reAddRes.status, 200);
  assert.equal((await model.listByOwner("owner-a")).length, 3);
  setDomainDecisionProbeForTests(null);

  // --- Per-entry check interval: inherit mapping + explicit choice ---
  const groupPolicy = { primary_interval_sec: 900, backup_interval_sec: 3600 };
  assert.equal(effectiveCheckIntervalSec({ kind: "nextdns", check_interval_sec: null }, groupPolicy, true), 900);
  assert.equal(effectiveCheckIntervalSec({ kind: "nextdns", check_interval_sec: null }, groupPolicy, false), 3600);
  assert.equal(effectiveCheckIntervalSec({ kind: "doh", check_interval_sec: null }, groupPolicy, true), 3600);
  assert.equal(effectiveCheckIntervalSec({ kind: "nextdns", check_interval_sec: 300 }, groupPolicy, false), 300);
  assert.equal(effectiveCheckIntervalSec({ kind: "nextdns", check_interval_sec: 0 }, groupPolicy, true), 0);
  assert.equal(effectiveCheckIntervalSec({ kind: "doh", check_interval_sec: null, builtin: true }, groupPolicy, true), null);
  assert.deepEqual(sanitizeCheckIntervalSec(null), { ok: true, value: null });
  assert.deepEqual(sanitizeCheckIntervalSec(10800), { ok: true, value: 10800 });
  assert.equal(sanitizeCheckIntervalSec(123).ok, false);
  // Profile failover checks obey the same per-entry choice.
  assert.equal(profileEndpointIntervalSec(0, groupPolicy, { check_interval_sec: null }), 900);
  assert.equal(profileEndpointIntervalSec(1, groupPolicy, { check_interval_sec: null }), 3600);
  assert.equal(profileEndpointIntervalSec(0, groupPolicy, { check_interval_sec: 1800 }), 1800);
  assert.equal(profileEndpointIntervalSec(0, groupPolicy, { check_interval_sec: 0 }), 0);

  // API exposes explicit + effective interval and group test domains.
  const getRes = await handleDnsRegistryRequest(
    new Request("https://example.test/api/account/dns-registry"),
    env, userA, ["api", "account", "dns-registry"], ctx
  );
  const getBody = await getRes.json() as { entries: Array<Record<string, unknown>> };
  const primaryView = getBody.entries.find((e) => e.id === teacherId)!;
  assert.equal(primaryView.check_interval_sec, null);
  assert.equal(primaryView.effective_check_interval_sec, 900, "first filtering reference inherits primary interval");
  assert.equal(primaryView.health_block_domain, "ads.health.test");
  const backupView = getBody.entries.find((e) => e.id === refs.teacher_ids[1])!;
  assert.equal(backupView.effective_check_interval_sec, 3600, "backup filtering reference inherits backup interval");

  const patchInterval = await handleDnsRegistryRequest(
    new Request(`https://example.test/api/account/dns-registry/${teacherId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ check_interval_sec: 300 })
    }),
    env, userA, ["api", "account", "dns-registry", teacherId], ctx
  );
  assert.equal(patchInterval.status, 200);
  const patchIntervalBody = await patchInterval.json() as { entry: { check_interval_sec: number; effective_check_interval_sec: number } };
  assert.equal(patchIntervalBody.entry.check_interval_sec, 300);
  assert.equal(patchIntervalBody.entry.effective_check_interval_sec, 300);
  const badInterval = await handleDnsRegistryRequest(
    new Request(`https://example.test/api/account/dns-registry/${teacherId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ check_interval_sec: 123 })
    }),
    env, userA, ["api", "account", "dns-registry", teacherId], ctx
  );
  assert.equal(badInterval.status, 400);

  // Setting filtering test domains on an entry saves them to its account
  // group and re-checks immediately (filtering becomes verified).
  const ccc = (await model.listByOwner("owner-a")).find((e) => e.url.endsWith("ccc333"))!;
  setDomainDecisionProbeForTests(async (url, domain) => {
    if (domain === "ads.filter.test" && url.includes("nextdns")) {
      return observeDnsPacket(packet(domain, 3));
    }
    return observeDnsPacket(packet(domain));
  });
  const patchDomains = await handleDnsRegistryRequest(
    new Request(`https://example.test/api/account/dns-registry/${ccc.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ health_block_domain: "ads.filter.test", health_allow_domain: "ok.filter.test" })
    }),
    env, userA, ["api", "account", "dns-registry", ccc.id], ctx
  );
  assert.equal(patchDomains.status, 200);
  const patchDomainsBody = await patchDomains.json() as { entry: { health_status: string; health_block_domain: string } };
  assert.equal(patchDomainsBody.entry.health_block_domain, "ads.filter.test");
  assert.equal(patchDomainsBody.entry.health_status, "healthy", "immediate re-check verifies filtering");

  // Scheduler adoption: registry job probes when the per-entry interval is
  // due, and never probes periodically when it is 0.
  const nowSec = Math.floor(Date.now() / 1000);
  await db.prepare("UPDATE dns_registry SET last_check_at = ?").bind(nowSec).run();
  await model.update("owner-a", ccc.id, { check_interval_sec: 300 }, nowSec);
  await db.prepare("UPDATE dns_registry SET last_check_at = ? WHERE id = ?").bind(nowSec - 400, ccc.id).run();
  let cccProbes = 0;
  setDomainDecisionProbeForTests(async (url, domain) => {
    if (url.includes("ccc333")) cccProbes += 1;
    if (domain === "ads.filter.test" && url.includes("nextdns")) return observeDnsPacket(packet(domain, 3));
    return observeDnsPacket(packet(domain));
  });
  await runRegistryHealthJobs(env);
  assert.ok(cccProbes > 0, "due per-entry interval (300s, last check 400s ago) is probed");
  await model.update("owner-a", ccc.id, { check_interval_sec: 0 }, nowSec);
  await db.prepare("UPDATE dns_registry SET last_check_at = ? WHERE id = ?").bind(nowSec - 100000, ccc.id).run();
  cccProbes = 0;
  await runRegistryHealthJobs(env);
  assert.equal(cccProbes, 0, "interval 0 disables periodic probing");
  setDomainDecisionProbeForTests(null);


  // --- Auto filtering verification from learned verdicts + URL editing ---
  {
    const auto = createDb();
    const autoSettings = legacySettings();
    delete autoSettings.domain_decisions!.health;
    await seedProfile(auto.db, "pa", "owner-c", autoSettings);
    await migrateOwnerToRegistry(auto.db, "owner-c");
    const autoModel = new DnsRegistryModel(auto.db);
    const autoEntries = await autoModel.listByOwner("owner-c");
    const autoTeacher = autoEntries.find((e) => e.url === TEACHER)!;
    const autoBackup = autoEntries.find((e) => e.url === TEACHER2)!;
    const fp = await fingerprintClassifierConfig(TEACHER);
    const t0 = Math.floor(Date.now() / 1000);
    const seedLearned = async (domain: string, verdict: string, at: number) => {
      await auto.db.prepare(
        "INSERT INTO domain_learned_verdicts (profile_id, classifier_fp, domain, verdict, learned_at) VALUES (?, ?, ?, ?, ?)"
      ).bind("pa", fp, domain, verdict, at).run();
    };
    // Newest BLOCK rows are a manual override and a malformed domain; both
    // must be skipped in favour of the newest usable learned verdicts.
    await seedLearned("manual.learned.test", "BLOCK", t0 + 30);
    await auto.db.prepare(
      "INSERT INTO domain_manual_overrides (profile_id, domain, verdict, updated_at) VALUES (?, ?, ?, ?)"
    ).bind("pa", "manual.learned.test", "ALLOW", t0 + 30).run();
    await seedLearned("bad domain", "BLOCK", t0 + 40);
    await seedLearned("ads.learned.test", "BLOCK", t0 + 20);
    await seedLearned("ok.learned.test", "ALLOW", t0 + 10);

    const probed: string[] = [];
    let adsBlocked = true;
    let allBlocked = false;
    let transportDown = false;
    setDomainDecisionProbeForTests(async (url, domain) => {
      probed.push(domain);
      if (transportDown) return emptyObservation(true);
      if (allBlocked && url.includes("nextdns") && (domain === "ads.learned.test" || domain === "ok.learned.test")) {
        return observeDnsPacket(packet(domain, 3));
      }
      if (domain === "ads.learned.test" && url.includes("nextdns") && adsBlocked) {
        return observeDnsPacket(packet(domain, 3));
      }
      return observeDnsPacket(packet(domain));
    });
    const learnedBefore = await auto.db.prepare(
      "SELECT COUNT(*) AS n FROM domain_learned_verdicts"
    ).first<{ n: number }>();
    const autoResult = await runRegistryHealthCheck({ db: auto.db, entry: autoTeacher, quotaProfileId: "pa" });
    assert.equal(autoResult.status, "healthy", "auto domains verify filtering");
    assert.equal(autoResult.filter_check_source, "auto");
    assert.equal(autoResult.filter_check_block_domain, "ads.learned.test");
    assert.equal(autoResult.filter_check_allow_domain, "ok.learned.test");
    assert.ok(!probed.includes("example.com"), "one merged round: no separate connectivity probe");
    assert.deepEqual([...new Set(probed)].sort(), ["ads.learned.test", "ok.learned.test"]);
    const learnedAfter = await auto.db.prepare(
      "SELECT COUNT(*) AS n FROM domain_learned_verdicts"
    ).first<{ n: number }>();
    assert.equal(learnedAfter!.n, learnedBefore!.n, "health probes never write learned verdicts");

    // One shared question per account: the backup has no learned
    // verdicts under its own fingerprint (it is rarely asked), yet it
    // verifies immediately against the same question as the primary.
    probed.length = 0;
    const backupResult = await runRegistryHealthCheck({
      db: auto.db, entry: autoBackup, quotaProfileId: "pa"
    });
    assert.equal(backupResult.status, "healthy",
      "backup verifies with the shared question, no verdicts of its own needed");
    assert.equal(backupResult.filter_check_source, "auto");
    assert.equal(backupResult.filter_check_block_domain, "ads.learned.test",
      "both entries are asked the same question");
    assert.deepEqual([...new Set(probed)].sort(), ["ads.learned.test", "ok.learned.test"]);
    const sharedRow = await autoModel.getSharedFilterCheck("owner-c");
    assert.equal(sharedRow?.block_domain, "ads.learned.test");
    assert.equal(sharedRow?.allow_domain, "ok.learned.test");

    // Pinned domains stay pinned even when a newer BLOCK verdict appears.
    // Routine round probes only the block domain: one question proves
    // connectivity and filtering, half the quota of probing both.
    await seedLearned("newer.learned.test", "BLOCK", t0 + 50);
    probed.length = 0;
    const pinnedEntry = (await autoModel.getById("owner-c", autoTeacher.id))!;
    assert.equal(pinnedEntry.filter_check_block_domain, "ads.learned.test");
    const routineResult = await runRegistryHealthCheck({ db: auto.db, entry: pinnedEntry, quotaProfileId: "pa" });
    assert.equal(routineResult.status, "healthy");
    assert.equal(routineResult.filter_check_last_probed, "block");
    assert.deepEqual([...new Set(probed)], ["ads.learned.test"],
      "routine check probes only the block domain, not the allow domain or example.com");

    // Manual full check probes both domains.
    probed.length = 0;
    const fullResult = await runRegistryHealthCheck({
      db: auto.db,
      entry: (await autoModel.getById("owner-c", autoTeacher.id))!,
      quotaProfileId: "pa",
      fullCheck: true
    });
    assert.equal(fullResult.status, "healthy");
    assert.equal(fullResult.filter_check_last_probed, "both");
    assert.deepEqual([...new Set(probed)].sort(), ["ads.learned.test", "ok.learned.test"]);

    // "Everything blocked" is caught when the allow side is probed, and
    // the next routine round re-verifies the allow side instead of
    // letting the block probe alone declare recovery.
    allBlocked = true;
    const allBlockedResult = await runRegistryHealthCheck({
      db: auto.db,
      entry: (await autoModel.getById("owner-c", autoTeacher.id))!,
      quotaProfileId: "pa",
      fullCheck: true
    });
    assert.equal(allBlockedResult.status, "filter_failed");
    assert.equal(allBlockedResult.reason, "expected_allow_blocked");
    probed.length = 0;
    const stillBlocked = await runRegistryHealthCheck({
      db: auto.db,
      entry: (await autoModel.getById("owner-c", autoTeacher.id))!,
      quotaProfileId: "pa"
    });
    assert.equal(stillBlocked.status, "filter_failed", "all-blocked does not masquerade as recovery");
    assert.deepEqual([...new Set(probed)].sort(), ["ads.learned.test", "ok.learned.test"]);
    allBlocked = false;
    const recovered = await runRegistryHealthCheck({
      db: auto.db,
      entry: (await autoModel.getById("owner-c", autoTeacher.id))!,
      quotaProfileId: "pa"
    });
    assert.equal(recovered.status, "healthy");
    probed.length = 0;
    await runRegistryHealthCheck({
      db: auto.db,
      entry: (await autoModel.getById("owner-c", autoTeacher.id))!,
      quotaProfileId: "pa"
    });
    assert.deepEqual([...new Set(probed)], ["ads.learned.test"], "back to single-probe routine after recovery");

    // Filtering stops blocking the pinned domain -> filter_failed, and
    // the abnormal block result triggers the allow-side probe.
    adsBlocked = false;
    probed.length = 0;
    const failedResult = await runRegistryHealthCheck({
      db: auto.db,
      entry: (await autoModel.getById("owner-c", autoTeacher.id))!,
      quotaProfileId: "pa"
    });
    assert.equal(failedResult.status, "filter_failed");
    assert.equal(failedResult.filter_check_source, "auto");
    assert.deepEqual([...new Set(probed)].sort(), ["ads.learned.test", "ok.learned.test"],
      "abnormal block result probes the allow domain to tell failure modes apart");

    // Unreachable is connectivity, not a filtering failure.
    adsBlocked = true;
    transportDown = true;
    const downEntry = (await autoModel.getById("owner-c", autoTeacher.id))!;
    downEntry.consecutive_failures = 5;
    const downResult = await runRegistryHealthCheck({ db: auto.db, entry: downEntry, quotaProfileId: "pa" });
    assert.equal(downResult.status, "unavailable");
    assert.notEqual(downResult.status, "filter_failed");
    transportDown = false;

    // Manual test domains win over auto-picked ones.
    const groupsNow = await autoModel.listGroups("owner-c");
    await autoModel.upsertGroup({
      ...groupsNow[0],
      health_block_domain: "ads.manual.test",
      health_allow_domain: "ok.manual.test",
      updated_at: t0
    });
    probed.length = 0;
    setDomainDecisionProbeForTests(async (url, domain) => {
      probed.push(domain);
      if (domain === "ads.manual.test" && url.includes("nextdns")) return observeDnsPacket(packet(domain, 3));
      return observeDnsPacket(packet(domain));
    });
    const manualResult = await runRegistryHealthCheck({
      db: auto.db,
      entry: (await autoModel.getById("owner-c", autoTeacher.id))!,
      quotaProfileId: "pa"
    });
    assert.equal(manualResult.filter_check_source, "manual");
    assert.equal(manualResult.filter_check_block_domain, "ads.manual.test");
    assert.ok(!probed.includes("example.com"));
    // Clear manual domains again for the URL-edit cases below.
    await autoModel.upsertGroup({
      ...groupsNow[0], health_block_domain: null, health_allow_domain: null, updated_at: t0
    });

    // Manual override: block domain only works (allow side optional),
    // and allow domain only pairs with the auto-picked block domain.
    const autoEnvEarly = { DB: auto.db } as unknown as Env;
    const userCEarly = { id: "owner-c", role: "user" } as unknown as User;
    const patchEarly = (id: string, body: Record<string, unknown>) => handleDnsRegistryRequest(
      new Request(`https://example.test/api/account/dns-registry/${id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      }),
      autoEnvEarly, userCEarly, ["api", "account", "dns-registry", id], ctx
    );
    setDomainDecisionProbeForTests(async (url, domain) => {
      probed.push(domain);
      if ((domain === "ads.manual.test" || domain === "ads.learned.test" || domain === "newer.learned.test") && url.includes("nextdns")) {
        return observeDnsPacket(packet(domain, 3));
      }
      return observeDnsPacket(packet(domain));
    });
    const blockOnlyRes = await patchEarly(autoTeacher.id, {
      health_block_domain: "ads.manual.test", health_allow_domain: ""
    });
    assert.equal(blockOnlyRes.status, 200, "manual block domain alone is accepted");
    const blockOnlyBody = await blockOnlyRes.json() as { entry: Record<string, unknown> };
    assert.equal(blockOnlyBody.entry.health_status, "healthy");
    assert.equal(blockOnlyBody.entry.health_block_domain, "ads.manual.test");
    assert.equal(blockOnlyBody.entry.health_allow_domain, null);
    assert.equal(blockOnlyBody.entry.filter_check_source, "manual");
    const allowOnlyRes = await patchEarly(autoTeacher.id, {
      health_block_domain: "", health_allow_domain: "ok.manualallow.test"
    });
    assert.equal(allowOnlyRes.status, 200, "manual allow domain alone is accepted");
    const allowOnlyBody = await allowOnlyRes.json() as { entry: Record<string, unknown> };
    assert.equal(allowOnlyBody.entry.health_status, "healthy");
    assert.equal(allowOnlyBody.entry.health_block_domain, null);
    assert.equal(allowOnlyBody.entry.filter_check_source, "auto",
      "allow-only override pairs with the auto-picked block domain");
    assert.ok(String(allowOnlyBody.entry.filter_check_block_domain).endsWith(".learned.test"));
    assert.equal(allowOnlyBody.entry.filter_check_allow_domain, "ok.manualallow.test");
    await patchEarly(autoTeacher.id, { health_block_domain: "", health_allow_domain: "" });

    // Failover switching with zero manual domains: the one shared
    // auto-picked question drives the profile job and switches to the
    // backup when the primary stops blocking it.
    const enableBackup = await profileSettings(auto.db, "pa");
    enableBackup.dns_refs!.disabled_teacher_ids = [];
    await auto.db.prepare("UPDATE profiles SET settings = ? WHERE id = ?")
      .bind(JSON.stringify(enableBackup), "pa").run();
    await syncOwnerProfiles(auto.db, "owner-c");
    setDomainDecisionProbeForTests(async (url, domain) => {
      probed.push(domain);
      if (domain === "ads.learned.test" && url.includes("nextdns")) return observeDnsPacket(packet(domain, 3));
      return observeDnsPacket(packet(domain));
    });
    await runRegistryHealthCheck({
      db: auto.db,
      entry: (await autoModel.getById("owner-c", autoBackup.id))!,
      quotaProfileId: "pa"
    });
    await runRegistryHealthCheck({
      db: auto.db,
      entry: (await autoModel.getById("owner-c", autoTeacher.id))!,
      quotaProfileId: "pa"
    });
    const materialized = await profileSettings(auto.db, "pa");
    assert.equal(materialized.domain_decisions?.health?.expected_block_domain, "ads.learned.test",
      "shared auto-picked question materializes into failover health config");
    // Primary stops blocking the shared question; both entries due.
    setDomainDecisionProbeForTests(async (url, domain) => {
      probed.push(domain);
      if (domain === "ads.learned.test" && url.includes("bbb222")) return observeDnsPacket(packet(domain, 3));
      return observeDnsPacket(packet(domain));
    });
    await auto.db.prepare("UPDATE dns_registry SET last_check_at = ? WHERE owner_id = ?")
      .bind(Math.floor(Date.now() / 1000) - 100000, "owner-c").run();
    probed.length = 0;
    await runProfileFailoverJob(autoEnvEarly, "pa", await profileSettings(auto.db, "pa"), "owner-c");
    const failoverState = await new NextDnsFailoverModel(auto.db).getFailoverState("pa");
    assert.equal(failoverState?.active_endpoint_id, autoBackup.id,
      "shared question drives failover switching with no manual test domains");
    assert.ok(probed.includes("ads.learned.test")
      && !probed.some((d) => d !== "ads.learned.test" && d !== "ok.learned.test"),
      "failover probes ask every entry the same shared question");

    // A brand-new entry in an account that already has verdicts is
    // asked the shared question right away.
    const freshEntry = {
      ...(await autoModel.getById("owner-c", autoBackup.id))!,
      id: "fresh-entry-eee555",
      name: "Fresh",
      url: "https://dns.nextdns.io/eee555",
      normalized_url: "https://dns.nextdns.io/eee555",
      account_group: "default",
      health_status: "unknown" as const,
      last_check_at: null,
      last_success_at: null,
      last_reason: null,
      filter_check_source: null,
      filter_check_block_domain: null,
      filter_check_allow_domain: null,
      filter_check_last_probed: null
    };
    await autoModel.insert(freshEntry);
    probed.length = 0;
    setDomainDecisionProbeForTests(async (url, domain) => {
      probed.push(domain);
      if (domain === "ads.learned.test" && url.includes("nextdns")) return observeDnsPacket(packet(domain, 3));
      return observeDnsPacket(packet(domain));
    });
    const freshResult = await runRegistryHealthCheck({ db: auto.db, entry: freshEntry, quotaProfileId: "pa" });
    assert.equal(freshResult.status, "healthy",
      "new entry verifies against the account's shared question immediately");
    assert.equal(freshResult.filter_check_source, "auto");
    assert.equal(freshResult.filter_check_block_domain, "ads.learned.test");
    assert.ok(!probed.includes("example.com"));

    // --- URL editing ---
    const autoEnv = { DB: auto.db } as unknown as Env;
    const userC = { id: "owner-c", role: "user" } as unknown as User;
    const patchEntry = (id: string, body: Record<string, unknown>) => handleDnsRegistryRequest(
      new Request(`https://example.test/api/account/dns-registry/${id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      }),
      autoEnv, userC, ["api", "account", "dns-registry", id], ctx
    );
    // Duplicate address is refused, not merged.
    const dupRes = await patchEntry(autoBackup.id, { url: TEACHER });
    assert.equal(dupRes.status, 409);
    assert.equal(((await dupRes.json()) as { error: string }).error, "dns_url_already_exists");
    // Referenced as DNS filtering -> cannot become general DNS.
    const kindRes = await patchEntry(autoTeacher.id, { url: "https://dns.quad9.net/dns-query" });
    assert.equal(kindRes.status, 409);
    assert.equal(((await kindRes.json()) as { error: string }).error, "dns_url_kind_conflict_filtering");
    // Change to another NextDNS id: references sync, immediate
    // re-check against the same shared question (the question belongs
    // to the account's policy, not to the old URL).
    probed.length = 0;
    const editRes = await patchEntry(autoTeacher.id, { url: "ddd444" });
    assert.equal(editRes.status, 200);
    const editBody = await editRes.json() as { entry: Record<string, unknown> };
    assert.equal(editBody.entry.url, "https://dns.nextdns.io/ddd444");
    assert.equal(editBody.entry.health_status, "healthy",
      "new URL is verified against the shared question right away");
    assert.equal(editBody.entry.filter_check_source, "auto");
    assert.equal(editBody.entry.filter_check_block_domain, "ads.learned.test");
    assert.deepEqual([...new Set(probed)].sort(), ["ads.learned.test", "ok.learned.test"]);
    assert.equal((await autoModel.getSharedFilterCheck("owner-c"))?.block_domain, "ads.learned.test",
      "changing one entry's URL does not clear the shared question");
    const synced = await profileSettings(auto.db, "pa");
    assert.equal(synced.domain_decisions?.classifier_url, "https://dns.nextdns.io/ddd444");
    assert.equal(synced.domain_decisions?.endpoints?.[0].url, "https://dns.nextdns.io/ddd444");
    assert.equal(synced.domain_decisions?.endpoints?.[0].id, autoTeacher.id, "reference id is stable");
    // Referenced for DNS resolution after allow -> cannot become filtering.
    const addQuad = await handleDnsRegistryRequest(
      new Request("https://example.test/api/account/dns-registry", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://dns.quad9.net/dns-query" })
      }),
      autoEnv, userC, ["api", "account", "dns-registry"], ctx
    );
    const quadId = ((await addQuad.json()) as { entry: { id: string } }).entry.id;
    const withQuad = await profileSettings(auto.db, "pa");
    withQuad.dns_refs!.allow_resolver_ids = [quadId];
    await auto.db.prepare("UPDATE profiles SET settings = ? WHERE id = ?")
      .bind(JSON.stringify(withQuad), "pa").run();
    const allowKindRes = await patchEntry(quadId, { url: "999aaa" });
    assert.equal(allowKindRes.status, 409);
    assert.equal(((await allowKindRes.json()) as { error: string }).error,
      "dns_url_kind_conflict_allow_resolver");
    setDomainDecisionProbeForTests(null);
  }

  // --- Shared question: one pool for the whole account ---
  {
    // Verdicts live only in another profile, under an unrelated
    // classifier fingerprint. The backup is checked first and still
    // gets the shared question: same pool, no per-entry split.
    const sharedDb = createDb();
    const sharedSettings = legacySettings();
    delete sharedSettings.domain_decisions!.health;
    await seedProfile(sharedDb.db, "pd1", "owner-d", sharedSettings);
    await seedProfile(sharedDb.db, "pd2", "owner-d", sharedSettings);
    await migrateOwnerToRegistry(sharedDb.db, "owner-d");
    const sharedModel = new DnsRegistryModel(sharedDb.db);
    const sharedEntries = await sharedModel.listByOwner("owner-d");
    const sharedPrimary = sharedEntries.find((e) => e.url === TEACHER)!;
    const sharedBackup = sharedEntries.find((e) => e.url === TEACHER2)!;
    const otherFp = await fingerprintClassifierConfig("https://dns.nextdns.io/ccc333");
    const t1 = Math.floor(Date.now() / 1000);
    const seedOther = async (domain: string, verdict: string, at: number) => {
      await sharedDb.db.prepare(
        "INSERT INTO domain_learned_verdicts (profile_id, classifier_fp, domain, verdict, learned_at) VALUES (?, ?, ?, ?, ?)"
      ).bind("pd2", otherFp, domain, verdict, at).run();
    };
    await seedOther("overridden.shared.test", "BLOCK", t1 + 30);
    await sharedDb.db.prepare(
      "INSERT INTO domain_manual_overrides (profile_id, domain, verdict, updated_at) VALUES (?, ?, ?, ?)"
    ).bind("pd1", "overridden.shared.test", "ALLOW", t1 + 30).run();
    await seedOther("ads.shared.test", "BLOCK", t1 + 20);
    await seedOther("ok.shared.test", "ALLOW", t1 + 10);
    let backupBlocks = true;
    setDomainDecisionProbeForTests(async (url, domain) => {
      if (domain === "ads.shared.test" && url.includes("aaa111")) return observeDnsPacket(packet(domain, 3));
      if (domain === "ads.shared.test" && url.includes("bbb222") && backupBlocks) {
        return observeDnsPacket(packet(domain, 3));
      }
      return observeDnsPacket(packet(domain));
    });
    const backupFirst = await runRegistryHealthCheck({
      db: sharedDb.db, entry: sharedBackup, quotaProfileId: "pd1"
    });
    assert.equal(backupFirst.status, "healthy",
      "backup checked first still gets the shared question from the account pool");
    assert.equal(backupFirst.filter_check_block_domain, "ads.shared.test",
      "manual override in any profile excludes the domain from the pool");
    const primaryNext = await runRegistryHealthCheck({
      db: sharedDb.db, entry: sharedPrimary, quotaProfileId: "pd1"
    });
    assert.equal(primaryNext.status, "healthy");
    assert.equal(primaryNext.filter_check_block_domain, backupFirst.filter_check_block_domain,
      "every filtering entry is asked the same question");
    // An entry that does not block the shared question is filtering
    // failure, not a reason to pick it a different question.
    backupBlocks = false;
    const backupFailed = await runRegistryHealthCheck({
      db: sharedDb.db,
      entry: (await sharedModel.getById("owner-d", sharedBackup.id))!,
      quotaProfileId: "pd1"
    });
    assert.equal(backupFailed.status, "filter_failed");
    assert.equal(backupFailed.filter_check_block_domain, "ads.shared.test");
    setDomainDecisionProbeForTests(null);

    // Only an account with no learned BLOCK verdict anywhere shows
    // unverified; connectivity is still checked.
    const emptyDb = createDb();
    await seedProfile(emptyDb.db, "pe", "owner-e", sharedSettings);
    await migrateOwnerToRegistry(emptyDb.db, "owner-e");
    const emptyModel = new DnsRegistryModel(emptyDb.db);
    const emptyTeacher = (await emptyModel.listByOwner("owner-e")).find((e) => e.url === TEACHER)!;
    const emptyProbed: string[] = [];
    setDomainDecisionProbeForTests(async (_url, domain) => {
      emptyProbed.push(domain);
      return observeDnsPacket(packet(domain));
    });
    const unverified = await runRegistryHealthCheck({
      db: emptyDb.db, entry: emptyTeacher, quotaProfileId: "pe"
    });
    assert.equal(unverified.status, "reachable");
    assert.equal(unverified.reason, "filtering_unverified");
    assert.equal(unverified.filter_check_source, null);
    assert.deepEqual(emptyProbed, ["example.com"],
      "account with no verdicts at all falls back to the connectivity probe");
    assert.equal(await emptyModel.getSharedFilterCheck("owner-e"), null);
    setDomainDecisionProbeForTests(null);

    // Upgrade seeding: an entry's pre-0097 pinned auto question becomes
    // the shared question instead of changing under the account.
    const seedDb = createDb();
    await seedProfile(seedDb.db, "pf", "owner-f", sharedSettings);
    await migrateOwnerToRegistry(seedDb.db, "owner-f");
    const seedModel = new DnsRegistryModel(seedDb.db);
    const seedEntries = await seedModel.listByOwner("owner-f");
    const seedPrimary = seedEntries.find((e) => e.url === TEACHER)!;
    const seedBackup = seedEntries.find((e) => e.url === TEACHER2)!;
    await seedModel.update("owner-f", seedPrimary.id, {
      health_status: "healthy",
      filter_check_source: "auto",
      filter_check_block_domain: "ads.pinned.test",
      filter_check_allow_domain: "ok.pinned.test",
      filter_check_last_probed: "block"
    }, t1);
    setDomainDecisionProbeForTests(async (url, domain) => {
      if (domain === "ads.pinned.test" && url.includes("nextdns")) return observeDnsPacket(packet(domain, 3));
      return observeDnsPacket(packet(domain));
    });
    const seededResult = await runRegistryHealthCheck({
      db: seedDb.db, entry: seedBackup, quotaProfileId: "pf"
    });
    assert.equal(seededResult.status, "healthy");
    assert.equal(seededResult.filter_check_block_domain, "ads.pinned.test",
      "pre-0097 pinned question seeds the shared question for every entry");
    assert.equal((await seedModel.getSharedFilterCheck("owner-f"))?.block_domain, "ads.pinned.test");
    setDomainDecisionProbeForTests(null);
  }

  // Allow-resolver candidates: legacy default + NextDNS filtered out.
  assert.deepEqual(allowResolverCandidates(legacySettings()), [
    "https://dns.google/dns-query",
    "https://cloudflare-dns.com/dns-query"
  ]);
  assert.deepEqual(
    allowResolverCandidates({ ...legacySettings(), allow_resolvers: [TEACHER, "https://dns.google/dns-query"] }),
    ["https://dns.google/dns-query"]
  );

  // Allow-resolver failover: transport failure and SERVFAIL switch to
  // backup; NXDOMAIN does not.
  const query = { name: "allow.test", type: "A", raw: buildDNSQuery("allow.test", "A") };
  const context = {
    profileId: "p1",
    startTime: Date.now(),
    env,
    ctx
  } as never;
  const request = new Request("https://example.test/dns-query");
  const settings: ProfileSettings = {
    ...legacySettings(),
    allow_resolvers: ["https://primary.example.test/dns-query", "https://backup.example.test/dns-query"]
  };
  const calls: string[] = [];
  const resultFor = (upstream: string, mode: string): ResolutionResult => ({
    answer: mode === "fail" ? new Uint8Array() : packet("allow.test", mode === "servfail" ? 2 : mode === "nxdomain" ? 3 : 0),
    ttl: 60,
    action: mode === "fail" ? "FAIL" : "PASS",
    reason: mode,
    latency: 1,
    diagnostics: { upstream_url: upstream, method: "POST", status: mode === "fail" ? 0 : 200 }
  } as ResolutionResult);

  for (const [primaryMode, expectCalls] of [["fail", 2], ["servfail", 2], ["nxdomain", 1], ["ok", 1]] as const) {
    calls.length = 0;
    setDomainDecisionAllowResolverForTests(async (_req, _q, _c, resolverSettings, _action, reason) => {
      const upstream = resolverSettings.upstream[0];
      calls.push(upstream);
      const r = resultFor(upstream, upstream.includes("primary") ? primaryMode : "ok");
      if (r.action === "PASS") r.reason = reason;
      return r;
    });
    const result = await resolveAllowWithFailover(request, query as never, context, settings, () => {});
    assert.equal(calls.length, expectCalls, `primary ${primaryMode}`);
    if (expectCalls === 2) {
      assert.match(result.reason || "", /backup resolver/);
      assert.equal(result.diagnostics?.upstream_url, "https://backup.example.test/dns-query");
    }
  }
  setDomainDecisionAllowResolverForTests(null);

  console.log("PASS dns registry");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
