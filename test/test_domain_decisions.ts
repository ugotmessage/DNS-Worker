/**
 * Domain decision layer: normalization, classification, learning, overrides, isolation, API denial.
 * Synthetic DNS fixtures only. No real NextDNS or user query data.
 */

import assert from "node:assert/strict";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { NodeD1Database, runMigrations } from "../src/serverfull/db";
import { normalizeDecisionHostname } from "../src/lib/domainDecisions/normalize";
import { classifyObservations } from "../src/lib/domainDecisions/classify";
import { observeDnsPacket } from "../src/lib/domainDecisions/observe";
import { fingerprintClassifierConfig } from "../src/lib/domainDecisions/fingerprint";
import { validateClassifierUrl, sanitizeDomainDecisionSettings } from "../src/lib/domainDecisions/settings";
import {
  previewDomainDecision,
  resolveLiveDomainDecision,
  resetDomainDecisionInflightForTests
} from "../src/lib/domainDecisions/engine";
import {
  setDomainDecisionProbeForTests,
  resetDomainDecisionProbeCounters,
  getDomainDecisionClassifierCallCount
} from "../src/lib/domainDecisions/probe";
import { DomainDecisionModel } from "../src/models/domainDecision";
import { GOOGLE_DOH_RESOLVER_URL } from "../src/lib/domainDecisions/constants";
import { pipeline } from "../src/pipeline";
import { setDomainDecisionAllowResolverForTests } from "../src/pipeline/decision";
import { pipelineCache, setCachedDnsEntry, getCachedDnsEntry, computeDnsCacheKeySync } from "../src/pipeline/cache";
import { handleProfilesRequest } from "../src/api/profiles";
import { handleApiRouter } from "../src/router/api";
import { signJWT, importJwtSecret } from "../src/lib/jwt";
import { buildDNSQuery, buildResponse, buildResponseMulti } from "../src/utils/dns";
import type { Env, ExecutionContext, ProfileSettings, User } from "../src/types";
import { isSafeUrl } from "../src/utils/validator";

const CLASSIFIER = "https://classifier.example.test/dns-query";
const CLASSIFIER_B = "https://classifier-b.example.test/dns-query";
const JWT_SECRET = "domain_decision_test_secret_that_is_long_enough_123";

function packet(domain: string, type: string, value: string | null, rcode = 0): Uint8Array {
  const query = buildDNSQuery(domain, type);
  if (rcode !== 0 || value === null) {
    return buildResponseMulti(query, [], rcode);
  }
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

async function seedProfile(
  db: NodeD1Database,
  profileId: string,
  ownerId: string,
  settings: ProfileSettings
) {
  const now = Math.floor(Date.now() / 1000);
  db.rawDb.prepare(
    "INSERT OR IGNORE INTO users (id, username, hashed_password, role, created_at) VALUES (?, ?, ?, ?, ?)"
  ).run(ownerId, ownerId, "hash", "user", now);
  await db.prepare(
    "INSERT INTO profiles (id, name, settings, owner_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).bind(profileId, profileId, JSON.stringify(settings), ownerId, now, now).run();
}

const ctx = {
  waitUntil() {},
  passThroughOnException() {}
} as unknown as ExecutionContext;

async function main() {
  console.log(">>> domain decision tests");

  // URL normalization
  {
    const a = normalizeDecisionHostname("https://Ads.Example.COM/path?q=1#frag");
    assert.ok(!("error" in a));
    assert.equal(a.hostname, "ads.example.com");
    assert.equal(a.discardedPath, true);
    const b = normalizeDecisionHostname("example.com/secret");
    assert.ok(!("error" in b));
    assert.equal(b.hostname, "example.com");
    const c = normalizeDecisionHostname("not a host");
    assert.ok("error" in c);
    const d = normalizeDecisionHostname("127.0.0.1");
    assert.ok("error" in d);
    console.log("   ✓ URL normalization discards path/query/fragment");
  }

  // Classification semantics
  {
    const sinkhole = classifyObservations(obs("ads.test", "A", "0.0.0.0"), null);
    assert.equal(sinkhole.verdict, "BLOCK");
    const allow = classifyObservations(obs("ok.test", "A", "1.2.3.4"), null);
    assert.equal(allow.verdict, "ALLOW");
    const nxBoth = classifyObservations(obs("missing.test", "A", null, 3), obs("missing.test", "A", null, 3));
    assert.equal(nxBoth.verdict, "UNKNOWN");
    const nxVsReal = classifyObservations(obs("blocked.test", "A", null, 3), obs("blocked.test", "A", "9.9.9.9"));
    assert.equal(nxVsReal.verdict, "BLOCK");
    const transport = classifyObservations(
      { ok: false, transportError: true, rcode: null, answers: [], truncated: false },
      null
    );
    assert.equal(transport.verdict, "UNKNOWN");
    const truncatedAllow = classifyObservations(
      { ok: true, transportError: false, rcode: 0, answers: [{ type: "A", data: "8.8.8.8" }], truncated: true },
      null
    );
    assert.equal(truncatedAllow.verdict, "UNKNOWN");
    const nxVsTruncatedOrdinary = classifyObservations(
      obs("blocked.test", "A", null, 3),
      { ok: true, transportError: false, rcode: 0, answers: [{ type: "A", data: "9.9.9.9" }], truncated: true }
    );
    assert.equal(nxVsTruncatedOrdinary.verdict, "UNKNOWN");
    console.log("   ✓ NXDOMAIN ambiguity and sinkhole classification");
  }

  // Classifier URL SSRF
  {
    assert.equal(validateClassifierUrl("https://127.0.0.1/dns-query").ok, false);
    assert.equal(validateClassifierUrl("http://classifier.example.test/dns-query").ok, false);
    assert.equal(validateClassifierUrl(GOOGLE_DOH_RESOLVER_URL).ok, false);
    assert.equal(validateClassifierUrl(CLASSIFIER).ok, true);
    assert.equal(isSafeUrl("https://192.168.1.1/dns-query"), false);
    const learning = sanitizeDomainDecisionSettings({ enabled: true, learning_enabled: true });
    assert.equal(learning.ok, false);
    console.log("   ✓ classifier URL validation rejects private/unsupported targets");
  }

  const { db } = createDb();
  const enabledSettings = baseSettings({
    domain_decisions: {
      enabled: true,
      classifier_url: CLASSIFIER,
      learning_enabled: true,
      unknown_policy: "BLOCK"
    }
  });
  await seedProfile(db, "profA", "userA", enabledSettings);
  await seedProfile(db, "profB", "userB", enabledSettings);
  await seedProfile(db, "profLegacy", "userA", baseSettings());

  const probeLog: string[] = [];
  setDomainDecisionProbeForTests(async (url, domain, type) => {
    probeLog.push(`${url}|${domain}|${type}`);
    await new Promise((r) => setTimeout(r, 20));
    if (domain === "blocked.test") return obs(domain, type, "0.0.0.0");
    if (domain === "allowed.test") return obs(domain, type, "8.8.8.8");
    if (domain === "missing.test") return obs(domain, type, null, 3);
    if (domain === "flaky.test") {
      return { ok: false, transportError: true, rcode: null, answers: [], truncated: false };
    }
    return obs(domain, type, "1.1.1.1");
  });

  // Manual override priority
  {
    const model = new DomainDecisionModel(db);
    const fp = await fingerprintClassifierConfig(CLASSIFIER);
    await model.upsertLearned("profA", fp, "allowed.test", "ALLOW");
    await model.upsertOverride("profA", "allowed.test", "BLOCK");
    const live = await resolveLiveDomainDecision({
      db,
      profileId: "profA",
      settings: enabledSettings,
      domain: "allowed.test"
    });
    assert.equal(live?.action, "BLOCK");
    assert.equal(live?.path, "manual_override");
    await model.deleteOverride("profA", "allowed.test");
    const restored = await resolveLiveDomainDecision({
      db,
      profileId: "profA",
      settings: enabledSettings,
      domain: "allowed.test"
    });
    assert.equal(restored?.action, "ALLOW");
    assert.equal(restored?.path, "learned_allow");
    console.log("   ✓ manual override priority and reset to learned");
  }

  // Learned routes + pipeline
  {
    resetDomainDecisionProbeCounters();
    resetDomainDecisionInflightForTests();
    const env = { DB: db, ASSETS: null } as unknown as Env;
    setDomainDecisionAllowResolverForTests(async (_req, query) => ({
      answer: buildResponse(query.raw, "A", "8.8.8.8"),
      ttl: 60,
      action: "PASS",
      reason: "Domain Decision Allow",
      latency: 1
    }));

    const blocked = await pipeline.process(
      new Request("https://dns.example.test/q"),
      { name: "blocked.test", type: "A", raw: buildDNSQuery("blocked.test", "A") },
      { profileId: "profA", startTime: Date.now(), env, ctx }
    );
    assert.equal(blocked.action, "BLOCK");

    const allowed = await pipeline.process(
      new Request("https://dns.example.test/q"),
      { name: "fresh-allow.test", type: "A", raw: buildDNSQuery("fresh-allow.test", "A") },
      { profileId: "profA", startTime: Date.now(), env, ctx }
    );
    assert.equal(allowed.action, "PASS");
    const learned = await new DomainDecisionModel(db).getLearned(
      "profA",
      await fingerprintClassifierConfig(CLASSIFIER),
      "fresh-allow.test"
    );
    assert.equal(learned?.verdict, "ALLOW");
    console.log("   ✓ learned/classifier BLOCK and ALLOW routes");
  }

  // Concurrent classifier dedupe
  {
    resetDomainDecisionProbeCounters();
    resetDomainDecisionInflightForTests();
    probeLog.length = 0;
    await Promise.all(
      Array.from({ length: 6 }, () =>
        resolveLiveDomainDecision({
          db,
          profileId: "profA",
          settings: enabledSettings,
          domain: "concurrent.test"
        })
      )
    );
    assert.equal(getDomainDecisionClassifierCallCount(), 1);
    console.log("   ✓ concurrent unknown domain uses one classifier operation");
  }

  // Profile / config isolation
  {
    const model = new DomainDecisionModel(db);
    const fpA = await fingerprintClassifierConfig(CLASSIFIER);
    const learnedB = await model.getLearned("profB", fpA, "fresh-allow.test");
    assert.equal(learnedB, null);
    const other = await resolveLiveDomainDecision({
      db,
      profileId: "profB",
      settings: enabledSettings,
      domain: "blocked.test"
    });
    assert.equal(other?.action, "BLOCK");
    const fpB = await fingerprintClassifierConfig(CLASSIFIER_B);
    await model.upsertLearned("profA", fpA, "iso.test", "ALLOW");
    const switched = await resolveLiveDomainDecision({
      db,
      profileId: "profA",
      settings: baseSettings({
        domain_decisions: {
          enabled: true,
          classifier_url: CLASSIFIER_B,
          learning_enabled: false,
          unknown_policy: "BLOCK"
        }
      }),
      domain: "iso.test"
    });
    assert.equal(switched?.path, "unavailable");
    assert.notEqual(fpA, fpB);
    console.log("   ✓ profile and classifier fingerprint isolation");
  }

  // NXDOMAIN not learned as ALLOW; unavailable classifier no learning
  {
    const model = new DomainDecisionModel(db);
    const fp = await fingerprintClassifierConfig(CLASSIFIER);
    const missing = await resolveLiveDomainDecision({
      db,
      profileId: "profA",
      settings: enabledSettings,
      domain: "missing.test"
    });
    assert.equal(missing?.action, "BLOCK");
    assert.equal(await model.getLearned("profA", fp, "missing.test"), null);

    const flaky = await resolveLiveDomainDecision({
      db,
      profileId: "profA",
      settings: enabledSettings,
      domain: "flaky.test"
    });
    assert.equal(flaky?.action, "BLOCK");
    assert.equal(await model.getLearned("profA", fp, "flaky.test"), null);
    console.log("   ✓ NXDOMAIN and unavailable classifier do not poison ALLOW records");
  }

  // Unknown policy ALLOW: resolve normally regardless of "on no match", never learn
  {
    const model = new DomainDecisionModel(db);
    const fp = await fingerprintClassifierConfig(CLASSIFIER);
    const mk = (defaultPolicy: "ALLOW" | "BLOCK", unknown: "BLOCK" | "FAIL" | "ALLOW") =>
      baseSettings({
        default_policy: defaultPolicy,
        domain_decisions: {
          enabled: true,
          classifier_url: CLASSIFIER,
          learning_enabled: true,
          unknown_policy: unknown
        }
      });

    // Filtering unavailable (flaky.test transport error) -> ALLOW, even
    // when "on no match" is block-all: the two settings are independent.
    const allow = await resolveLiveDomainDecision({
      db, profileId: "profA", settings: mk("BLOCK", "ALLOW"), domain: "flaky.test"
    });
    assert.equal(allow?.action, "ALLOW");
    assert.equal(allow?.path, "unavailable");
    assert.equal(allow?.persistLearned, undefined);
    assert.equal(await model.getLearned("profA", fp, "flaky.test"), null,
      "no-answer allow must not be learned as a filtering ALLOW");

    // Legacy stored "DEFAULT" reads as ALLOW
    const legacySettings = mk("BLOCK", "ALLOW");
    (legacySettings.domain_decisions as Record<string, unknown>).unknown_policy = "DEFAULT";
    const legacy = await resolveLiveDomainDecision({
      db, profileId: "profA", settings: legacySettings, domain: "flaky.test"
    });
    assert.equal(legacy?.action, "ALLOW", "legacy DEFAULT must read as ALLOW");
    const fail = await resolveLiveDomainDecision({
      db, profileId: "profA", settings: mk("ALLOW", "FAIL"), domain: "flaky.test"
    });
    assert.equal(fail?.action, "FAIL");
    const hardBlock = await resolveLiveDomainDecision({
      db, profileId: "profA", settings: mk("ALLOW", "BLOCK"), domain: "flaky.test"
    });
    assert.equal(hardBlock?.action, "BLOCK");

    // Settings validation accepts ALLOW, maps legacy DEFAULT to ALLOW, rejects junk
    const sanitizedAllow = sanitizeDomainDecisionSettings({
      enabled: true, classifier_url: CLASSIFIER, learning_enabled: true, unknown_policy: "ALLOW"
    });
    assert.equal(sanitizedAllow.ok && sanitizedAllow.value.unknown_policy, "ALLOW");
    const sanitizedLegacy = sanitizeDomainDecisionSettings({
      enabled: true, classifier_url: CLASSIFIER, learning_enabled: true, unknown_policy: "DEFAULT"
    });
    assert.equal(sanitizedLegacy.ok && sanitizedLegacy.value.unknown_policy, "ALLOW",
      "legacy DEFAULT writes back as ALLOW");
    assert.equal(sanitizeDomainDecisionSettings({
      enabled: true, classifier_url: CLASSIFIER, learning_enabled: true, unknown_policy: "MAYBE"
    }).ok, false);

    // Pipeline: no-answer allow resolves, is labelled, and skips cache
    await seedProfile(db, "profDefault", "userA", mk("BLOCK", "ALLOW"));
    let seenReason = "";
    let seenCache: boolean | undefined;
    setDomainDecisionAllowResolverForTests(async (_req, query, _ctx2, _settings, _action, reason, _track, opts) => {
      seenReason = reason || "";
      seenCache = opts?.cacheResult;
      return {
        answer: buildResponse(query.raw, "A", "8.8.8.8"),
        ttl: 60, action: "PASS", reason, latency: 1
      };
    });
    const env = { DB: db, ASSETS: null } as unknown as Env;
    const viaAllow = await pipeline.process(
      new Request("https://dns.example.test/q"),
      { name: "flaky.test", type: "A", raw: buildDNSQuery("flaky.test", "A") },
      { profileId: "profDefault", startTime: Date.now(), env, ctx }
    );
    assert.equal(viaAllow.action, "PASS");
    assert.match(seenReason, /DNS filtering no answer; allow/);
    assert.equal(seenCache, false, "no-answer allow answer must not be cached");
    assert.equal(await model.getLearned("profDefault", fp, "flaky.test"), null);
    console.log("   ✓ unknown policy ALLOW resolves regardless of on-no-match, no learning, no cache");
  }

  // Learning switch off: no classifier, no silent allow
  {
    resetDomainDecisionProbeCounters();
    const live = await resolveLiveDomainDecision({
      db,
      profileId: "profA",
      settings: baseSettings({
        domain_decisions: {
          enabled: true,
          classifier_url: CLASSIFIER,
          learning_enabled: false,
          unknown_policy: "BLOCK"
        }
      }),
      domain: "never-seen.test"
    });
    assert.equal(live?.action, "BLOCK");
    assert.equal(getDomainDecisionClassifierCallCount(), 0);
    const preview = await previewDomainDecision({
      db,
      profileId: "profA",
      settings: baseSettings({
        domain_decisions: {
          enabled: true,
          classifier_url: CLASSIFIER,
          learning_enabled: false,
          unknown_policy: "BLOCK"
        }
      }),
      rules: [],
      input: "never-seen.test"
    });
    assert.ok(!("error" in preview));
    assert.equal(preview.observed?.verdict, "ALLOW");
    assert.equal(preview.effective_action, "BLOCK");
    assert.equal(preview.resolution_path, "unavailable");
    console.log("   ✓ learning disabled uses fail-closed unknown policy");
  }

  // Feature disabled preserves legacy (null decision)
  {
    const live = await resolveLiveDomainDecision({
      db,
      profileId: "profLegacy",
      settings: baseSettings(),
      domain: "legacy.test"
    });
    assert.equal(live, null);
    console.log("   ✓ opt-in default disabled leaves legacy profiles unchanged");
  }

  // Cache invalidation on override
  {
    const env = { DB: db, ASSETS: null } as unknown as Env;
    const key = computeDnsCacheKeySync("profA", "allowed.test", "A", "v")!;
    setCachedDnsEntry(key, {
      profileId: "profA",
      answer: buildResponse(buildDNSQuery("allowed.test", "A"), "A", "1.2.3.4"),
      ttl: 60,
      action: "PASS",
      expiresAt: Date.now() + 60_000
    });
    assert.ok(getCachedDnsEntry(key));
    const user: User = { id: "userA", username: "userA", role: "user" };
    const res = await handleProfilesRequest(
      new Request("https://admin.example.test/api/profiles/profA/domain-decisions/override", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ input: "https://allowed.test/path", verdict: "BLOCK" })
      }),
      env,
      user,
      ctx
    );
    assert.equal(res.status, 200);
    assert.equal(getCachedDnsEntry(key), null);
    console.log("   ✓ override invalidates hot DNS cache immediately");
  }

  // Preview does not persist override
  {
    const preview = await previewDomainDecision({
      db,
      profileId: "profA",
      settings: enabledSettings,
      rules: [],
      input: "https://preview.test/x?y=1"
    });
    assert.ok(!("error" in preview));
    assert.equal(preview.hostname, "preview.test");
    assert.equal(preview.discarded_path, true);
    const override = await new DomainDecisionModel(db).getOverride("profA", "preview.test");
    assert.equal(override, null);
    console.log("   ✓ test preview does not save a manual override");
  }

  // Decision table stores no IPs
  {
    const cols = db.rawDb.prepare("PRAGMA table_info(domain_learned_verdicts)").all() as Array<{ name: string }>;
    const names = cols.map((c) => c.name);
    assert.deepEqual(names.sort(), ["classifier_fp", "domain", "learned_at", "profile_id", "verdict"].sort());
    console.log("   ✓ learned table persists hostname and verdict only");
  }

  // Auth / RBAC / CSRF
  {
    const env = { DB: db, ASSETS: null, JWT_SECRET } as unknown as Env;
    const unauth = await handleApiRouter(
      new Request("https://admin.example.test/api/profiles/profA/domain-decisions"),
      new URL("https://admin.example.test/api/profiles/profA/domain-decisions"),
      env,
      ctx,
      { isServerfull: false, dbService: "D1", nonce: "n" }
    );
    assert.equal(unauth.response.status, 401);

    const other: User = { id: "userB", username: "userB", role: "user" };
    const denied = await handleProfilesRequest(
      new Request("https://admin.example.test/api/profiles/profA/domain-decisions"),
      env,
      other,
      ctx
    );
    assert.equal(denied.status, 404);

    const now = Math.floor(Date.now() / 1000);
    db.rawDb.prepare(
      "INSERT INTO sessions (id, user_id, expires_at, created_at, last_active_at, is_paused) VALUES (?, ?, ?, ?, ?, 0)"
    ).run("sessA", "userA", now + 3600, now, now);
    const token = await signJWT({ userId: "userA", role: "user", sessionId: "sessA", exp: now + 3600 }, await importJwtSecret(JWT_SECRET));
    const csrf = await handleApiRouter(
      new Request("https://admin.example.test/api/profiles/profA/domain-decisions/test", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ input: "example.com" })
      }),
      new URL("https://admin.example.test/api/profiles/profA/domain-decisions/test"),
      env,
      ctx,
      { isServerfull: false, dbService: "D1", nonce: "n" }
    );
    assert.equal(csrf.response.status, 403);
    console.log("   ✓ unauthenticated, cross-owner, and CSRF requests are denied");
  }

  // Lookup card API: recent 20 learned + real total, not a 500-row dump
  {
    const model = new DomainDecisionModel(db);
    const fp = await fingerprintClassifierConfig(CLASSIFIER);
    const before = await model.countLearned("profA", [fp]);
    const base = Math.floor(Date.now() / 1000) + 10_000;
    for (let i = 0; i < 25; i++) {
      db.rawDb.prepare(
        "INSERT OR REPLACE INTO domain_learned_verdicts (profile_id, classifier_fp, domain, verdict, learned_at) VALUES (?, ?, ?, ?, ?)"
      ).run("profA", fp, `recent-${i}.test`, i % 2 ? "ALLOW" : "BLOCK", base + i);
    }
    // A stale source that is no longer configured must not inflate the total.
    const staleFp = await fingerprintClassifierConfig(CLASSIFIER_B);
    db.rawDb.prepare(
      "INSERT OR REPLACE INTO domain_learned_verdicts (profile_id, classifier_fp, domain, verdict, learned_at) VALUES (?, ?, ?, ?, ?)"
    ).run("profA", staleFp, "stale-source.test", "BLOCK", base + 999);

    const env = { DB: db, ASSETS: null } as unknown as Env;
    const user: User = { id: "userA", username: "userA", role: "user" };
    const res = await handleProfilesRequest(
      new Request("https://admin.example.test/api/profiles/profA/domain-decisions"),
      env,
      user,
      ctx
    );
    assert.equal(res.status, 200);
    const body = await res.json() as {
      learned: Array<{ domain: string; verdict: string; learned_at: number }>;
      learned_total: number;
    };
    assert.equal(body.learned.length, 20, "only the most recent 20 learned domains are returned");
    assert.equal(body.learned[0].domain, "recent-24.test", "newest learned first");
    assert.equal(body.learned_total, before + 25, "learned_total is the real distinct count");
    assert.ok(!body.learned.some((row) => row.domain === "stale-source.test"));
    console.log("   ✓ lookup API returns recent 20 learned plus real total");
  }

  // Store error fail closed
  {
    const broken = {
      prepare() {
        throw new Error("db down");
      }
    };
    const live = await resolveLiveDomainDecision({
      db: broken as any,
      profileId: "profA",
      settings: enabledSettings,
      domain: "allowed.test"
    });
    assert.equal(live?.action, "FAIL");
    console.log("   ✓ decision store errors fail closed");
  }

  // Custom rule conflict shown and custom rule wins in preview
  {
    const preview = await previewDomainDecision({
      db,
      profileId: "profA",
      settings: enabledSettings,
      rules: [{ id: 1, profile_id: "profA", type: "ALLOW", pattern: "allowed.test", enabled: 1 }],
      input: "allowed.test"
    });
    assert.ok(!("error" in preview));
    assert.equal(preview.custom_rule?.type, "ALLOW");
    assert.equal(preview.effective_action, "ALLOW");
    assert.equal(preview.resolution_path, "custom_rule");
    console.log("   ✓ existing custom rules keep precedence and conflicts are visible");
  }

  setDomainDecisionProbeForTests(null);
  setDomainDecisionAllowResolverForTests(null);
  await pipelineCache.clear("profA", false);
  console.log("PASS domain decisions");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
