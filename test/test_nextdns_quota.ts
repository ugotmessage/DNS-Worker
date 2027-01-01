/**
 * NextDNS default-on decisions and monthly query counting.
 * Synthetic fixtures only. No real NextDNS calls.
 */

import assert from "node:assert/strict";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { NodeD1Database, runMigrations } from "../src/serverfull/db";
import { readDomainDecisionSettings } from "../src/lib/domainDecisions/settings";
import {
  resolveLiveDomainDecision,
  resetDomainDecisionInflightForTests
} from "../src/lib/domainDecisions/engine";
import {
  setDomainDecisionProbeForTests,
  resetDomainDecisionProbeCounters,
  getDomainDecisionClassifierCallCount
} from "../src/lib/domainDecisions/probe";
import { fingerprintClassifierConfig } from "../src/lib/domainDecisions/fingerprint";
import {
  NEXTDNS_MONTHLY_QUERY_LIMIT,
  normalizeNextDnsUrl,
  readNextDnsQuota,
  recordNextDnsQuery,
  taipeiMonthKey
} from "../src/lib/nextdnsQuota";
import type { ProfileSettings } from "../src/types";

const NEXTDNS = "https://dns.nextdns.io/abc123";

function settings(extra: Partial<ProfileSettings> = {}): ProfileSettings {
  return {
    upstream: [NEXTDNS],
    ecs: { enabled: false, use_client_ip: false },
    log_retention_days: 7,
    default_policy: "ALLOW",
    block_mode: "NULL_IP",
    ...extra
  };
}

async function runTests() {
  console.log(">>> [TEST] NextDNS quota and default decisions");

  assert.equal(normalizeNextDnsUrl("https://dns.nextdns.io/abc123/"), NEXTDNS);
  assert.equal(normalizeNextDnsUrl("abc123.dns.nextdns.io"), "https://abc123.dns.nextdns.io");
  assert.equal(normalizeNextDnsUrl("https://dns.google/dns-query"), "");

  const auto = readDomainDecisionSettings(settings());
  assert.equal(auto.enabled, true);
  assert.equal(auto.learning_enabled, true);
  assert.equal(auto.classifier_url, NEXTDNS);

  const disabled = readDomainDecisionSettings(settings({
    domain_decisions: { enabled: false, learning_enabled: false }
  }));
  assert.equal(disabled.enabled, false);
  assert.equal(disabled.learning_enabled, false);

  const other = readDomainDecisionSettings(settings({
    upstream: ["https://dns.example.test/dns-query"]
  }));
  assert.equal(other.enabled, false);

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

  await recordNextDnsQuery(db as never, "p1", NEXTDNS);
  await recordNextDnsQuery(db as never, "p1", "https://dns.nextdns.io/abc123/");
  await recordNextDnsQuery(db as never, "p1", "https://dns.google/dns-query");
  const usage = await readNextDnsQuota(db as never, "p1", NEXTDNS);
  assert.equal(usage.tracked, true);
  assert.equal(usage.month, taipeiMonthKey());
  assert.equal(usage.used, 2);
  assert.equal(usage.limit, NEXTDNS_MONTHLY_QUERY_LIMIT);
  assert.equal(usage.guard_active, false);

  const otherMonth = await readNextDnsQuota(db as never, "p1", "https://dns.nextdns.io/other1");
  assert.equal(otherMonth.used, 0);

  const fp = await fingerprintClassifierConfig(NEXTDNS);
  sqlite.prepare(`
    INSERT INTO nextdns_query_counters (profile_id, config_fp, month_key, query_count, updated_at)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT (profile_id, config_fp, month_key)
    DO UPDATE SET query_count = excluded.query_count
  `).run("p1", fp, taipeiMonthKey(), NEXTDNS_MONTHLY_QUERY_LIMIT, now);

  resetDomainDecisionInflightForTests();
  resetDomainDecisionProbeCounters();
  setDomainDecisionProbeForTests(async (_url, domain) => ({
    ok: true,
    transportError: false,
    rcode: 0,
    truncated: false,
    answers: [{ type: "A", data: domain === "ads.test" ? "0.0.0.0" : "1.2.3.4" }]
  }));

  const blocked = await resolveLiveDomainDecision({
    db: db as never,
    profileId: "p1",
    settings: settings(),
    domain: "fresh.test"
  });
  assert.equal(blocked?.action, "ALLOW");
  assert.equal(getDomainDecisionClassifierCallCount(), 1);

  sqlite.prepare(
    "INSERT INTO domain_learned_verdicts (profile_id, classifier_fp, domain, verdict, learned_at) VALUES (?, ?, ?, ?, ?)"
  ).run("p1", fp, "known.test", "ALLOW", now);
  const learned = await resolveLiveDomainDecision({
    db: db as never,
    profileId: "p1",
    settings: settings(),
    domain: "known.test"
  });
  assert.equal(learned?.action, "ALLOW");
  assert.equal(getDomainDecisionClassifierCallCount(), 1);

  setDomainDecisionProbeForTests(null);
  console.log("   ✓ NextDNS stays on by default, counts the current config, and keeps asking after the monthly figure");
}

runTests().catch((error) => {
  console.error(error);
  process.exit(1);
});
