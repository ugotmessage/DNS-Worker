/**
 * Client-query split: asked NextDNS vs handled locally, and pass vs block.
 * Synthetic fixtures only. No real NextDNS calls.
 */

import assert from "node:assert/strict";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { NodeD1Database, runMigrations } from "../src/serverfull/db";
import {
  decisionOutcome,
  readDecisionBreakdown,
  recordDecisionEvent
} from "../src/lib/decisionStats";
import {
  resolveLiveDomainDecision,
  resetDomainDecisionInflightForTests
} from "../src/lib/domainDecisions/engine";
import {
  setDomainDecisionProbeForTests,
  resetDomainDecisionProbeCounters
} from "../src/lib/domainDecisions/probe";
import { fingerprintClassifierConfig } from "../src/lib/domainDecisions/fingerprint";
import { buildDNSQuery, buildResponse } from "../src/utils/dns";
import type { Context, ProfileSettings, ResolutionResult } from "../src/types";

const NEXTDNS = "https://dns.nextdns.io/abc123";

function settings(): ProfileSettings {
  return {
    upstream: [NEXTDNS],
    ecs: { enabled: false, use_client_ip: false },
    log_retention_days: 7,
    default_policy: "ALLOW",
    block_mode: "NULL_IP"
  };
}

function packet(domain: string, value: string): Uint8Array {
  return buildResponse(buildDNSQuery(domain, "A"), "A", value, 60, 0);
}

function result(action: ResolutionResult["action"], answer: Uint8Array, reason?: string): ResolutionResult {
  return { answer, ttl: 60, action, reason, latency: 1 };
}

async function runTests() {
  console.log(">>> [TEST] Decision handling split");

  assert.equal(decisionOutcome(result("PASS", packet("ok.test", "1.2.3.4"))), "PASS");
  assert.equal(decisionOutcome(result("PASS", packet("ads.test", "0.0.0.0"))), "BLOCK");
  assert.equal(decisionOutcome(result("BLOCK", packet("ads.test", "0.0.0.0"))), "BLOCK");
  assert.equal(decisionOutcome(result("REDIRECT", new Uint8Array())), "REDIRECT");
  assert.equal(decisionOutcome(result("FAIL", new Uint8Array())), "FAIL");

  const sqlite = new DatabaseSync(":memory:");
  runMigrations(sqlite, path.join(process.cwd(), "migrations"));
  const db = new NodeD1Database(sqlite);
  const now = Math.floor(Date.now() / 1000);
  sqlite.prepare(
    "INSERT INTO users (id, username, hashed_password, role, created_at) VALUES (?, ?, ?, ?, ?)"
  ).run("owner", "owner", "hash", "user", now);
  sqlite.prepare(
    "INSERT INTO profiles (id, name, settings, owner_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).run("p1", "p1", JSON.stringify(settings()), "owner", now, now);

  const pending: Promise<unknown>[] = [];
  const makeContext = (askedNextDns: boolean): Context => ({
    profileId: "p1",
    accessPointId: "ap1",
    startTime: Date.now(),
    env: { DB: db } as unknown as Context["env"],
    ctx: {
      waitUntil(promise: Promise<unknown>) {
        pending.push(promise);
      }
    } as Context["ctx"],
    askedNextDns
  });

  const localPass = makeContext(false);
  recordDecisionEvent(localPass, result("PASS", packet("ok.test", "1.2.3.4")));
  recordDecisionEvent(localPass, result("PASS", packet("ok.test", "1.2.3.4")));
  recordDecisionEvent(makeContext(false), result("BLOCK", packet("rule.test", "0.0.0.0"), "Domain Decision"));
  recordDecisionEvent(makeContext(true), result("PASS", packet("fresh.test", "8.8.8.8"), "Domain Decision Allow"));
  recordDecisionEvent(makeContext(true), result("PASS", packet("ads.test", "0.0.0.0")));
  recordDecisionEvent(makeContext(true), result("PASS", packet("verify.test", "1.1.1.1"), "Internal Verification"));
  await Promise.all(pending);

  const breakdown = await readDecisionBreakdown(db as never, "p1", now - 10, now + 10, "ap1");
  assert.equal(breakdown.local.pass, 1);
  assert.equal(breakdown.local.block, 1);
  assert.equal(breakdown.nextdns.pass, 1);
  assert.equal(breakdown.nextdns.block, 1);
  assert.ok(breakdown.recorded_since);

  const otherAp = await readDecisionBreakdown(db as never, "p1", now - 10, now + 10, "missing");
  assert.equal(otherAp.local.pass + otherAp.nextdns.pass + otherAp.local.block + otherAp.nextdns.block, 0);

  resetDomainDecisionInflightForTests();
  resetDomainDecisionProbeCounters();
  setDomainDecisionProbeForTests(async (_url, domain) => ({
    ok: true,
    transportError: false,
    rcode: 0,
    truncated: false,
    answers: [{ type: "A", data: domain === "ads.test" ? "0.0.0.0" : "9.9.9.9" }]
  }));

  const fresh = makeContext(false);
  const classified = await resolveLiveDomainDecision({
    db: db as never,
    profileId: "p1",
    settings: settings(),
    domain: "fresh-classify.test",
    context: fresh
  });
  assert.equal(classified?.action, "ALLOW");
  assert.equal(fresh.askedNextDns, true);

  const fp = await fingerprintClassifierConfig(NEXTDNS);
  sqlite.prepare(
    "INSERT INTO domain_learned_verdicts (profile_id, classifier_fp, domain, verdict, learned_at) VALUES (?, ?, ?, ?, ?)"
  ).run("p1", fp, "known.test", "ALLOW", now);
  const learnedCtx = makeContext(false);
  const learned = await resolveLiveDomainDecision({
    db: db as never,
    profileId: "p1",
    settings: settings(),
    domain: "known.test",
    context: learnedCtx
  });
  assert.equal(learned?.action, "ALLOW");
  assert.equal(learnedCtx.askedNextDns, false);

  setDomainDecisionProbeForTests(null);
  console.log("   ✓ queries split into NextDNS and local handling, with pass and block counted separately");
}

runTests().catch((error) => {
  console.error(error);
  process.exit(1);
});
