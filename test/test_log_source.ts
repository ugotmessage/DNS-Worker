/**
 * Log source categories: every pipeline reason classifies into the category
 * shown in logs/statistics, legacy reasons included; SQL filter and block
 * source split agree with the JS classifier. Synthetic fixtures only.
 */

import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { NodeD1Database } from "../src/serverfull/db";
import { LogCoreModel } from "../src/models/log/core";
import { LogDomainAnalytics } from "../src/models/log/analytics/domains";
import { classifyLogReason, logSourceCaseSql } from "../src/lib/logSource";

const CASES: Array<[string | null | undefined, string]> = [
  ["External List: ads.example.com", "external_list"],
  ["External List: ||tracker.example.net", "external_list"],
  ["External List: Exception", "external_list"],
  ["External List: DNS Rewrite (NXDOMAIN)", "external_list"],
  ["External List: Pattern", "external_list"],
  ["External List (hagezi)", "external_list"],
  ["Whitelist", "custom_rule"],
  ["Rule: nas.home.lan", "custom_rule"],
  ["Blacklist: ads.example.com", "custom_rule"],
  ["Custom Rule (BLOCK)", "custom_rule"],
  ["Custom Redirect", "custom_rule"],
  ["Domain Decision: Learned", "learned"],
  ["Domain Decision Allow: Learned", "learned"],
  ["Domain Decision: Manual Override", "manual"],
  ["Domain Decision Allow: Manual Override", "manual"],
  ["Domain Decision: DNS Filtering", "dns_filtering"],
  ["Domain Decision Allow: DNS Filtering", "dns_filtering"],
  ["Domain Decision: No Answer", "dns_filtering"],
  ["Domain Decision", "dns_filtering"],
  ["Domain Decision Allow", "dns_filtering"],
  ["DNS filtering no answer; allow", "dns_filtering"],
  ["DNS filtering no answer; allow (backup resolver)", "dns_filtering"],
  ["Upstream Block", "dns_filtering"],
  ["Default Policy", "default_policy"],
  ["Filtering Paused", "paused"],
  ["Memory Cache", "cache"],
  ["Upstream Resolved", "other"],
  ["ECH Rewritten", "other"],
  ["Fail-Open Fallback", "other"],
  ["Internal Verification", "other"],
  ["Domain decision unavailable", "other"],
  [null, "other"],
  [undefined, "other"],
  ["", "other"],
];

async function runTests() {
  console.log(">>> [TEST] Log source categories");
  for (const [reason, expected] of CASES) {
    assert.equal(classifyLogReason(reason), expected, `reason=${reason}`);
  }

  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec(`
    CREATE TABLE logs (
      profile_id TEXT NOT NULL, timestamp INTEGER NOT NULL, id INTEGER NOT NULL,
      access_point_id TEXT, client_ip TEXT, geo_country TEXT, domain TEXT NOT NULL,
      record_type TEXT NOT NULL, protocol TEXT, action TEXT NOT NULL, reason TEXT,
      answer TEXT, dest_geoip TEXT, ecs TEXT, upstream TEXT, upstream_protocol TEXT,
      decision_source TEXT, nextdns_url TEXT, latency INTEGER, dest_country_code TEXT,
      dest_country TEXT, dest_isp TEXT, encrypt_version INTEGER DEFAULT 0,
      kem_key_id TEXT, encrypted_payload TEXT,
      PRIMARY KEY (profile_id, timestamp, id)
    );
    CREATE TABLE access_points (id TEXT PRIMARY KEY, name TEXT);
    CREATE TABLE kem_keys (id TEXT PRIMARY KEY, kem_ct TEXT);
  `);
  const db = new NodeD1Database(sqlite);
  const model = new LogCoreModel(db);
  const now = 1_700_000_100;
  const rows: Array<[number, string, string, string]> = [
    [1, "ads.test", "BLOCK", "External List: ads.test"],
    [2, "tracker.test", "BLOCK", "External List: ||tracker.test"],
    [3, "mine.test", "BLOCK", "Blacklist: mine.test"],
    [4, "learned.test", "BLOCK", "Domain Decision: Learned"],
    [5, "live.test", "BLOCK", "Domain Decision: DNS Filtering"],
    [6, "legacy.test", "BLOCK", "Domain Decision"],
    [7, "manual.test", "BLOCK", "Domain Decision: Manual Override"],
    [8, "policy.test", "BLOCK", "Default Policy"],
    [9, "ok.test", "PASS", "Domain Decision Allow: Learned"],
    [10, "plain.test", "PASS", "Upstream Resolved"],
  ];
  for (const [id, domain, action, reason] of rows) {
    await model.insert({
      profile_id: "p1", timestamp: now + id, id, client_ip: "192.0.2.10",
      geo_country: "TW", domain, record_type: "A", action, reason,
      answer: action === "BLOCK" ? "0.0.0.0" : "1.2.3.4",
    });
  }

  // SQL CASE agrees with JS classifier for every stored reason.
  const { results } = await db.prepare(
    `SELECT reason, ${logSourceCaseSql("reason")} AS category FROM logs ORDER BY id`
  ).all<{ reason: string; category: string }>();
  for (const row of results) {
    assert.equal(row.category, classifyLogReason(row.reason), `sql reason=${row.reason}`);
  }

  const external = await model.getLogs("p1", {
    since: now - 10, until: now + 100, category: "external_list", limit: 50,
  });
  assert.deepEqual(external.map((r) => r.id).sort(), [1, 2]);

  const learned = await model.getLogs("p1", {
    since: now - 10, until: now + 100, category: "learned", limit: 50,
  });
  assert.deepEqual(learned.map((r) => r.id).sort(), [4, 9]);

  // Category filter composes with status filter.
  const learnedBlocked = await model.getLogs("p1", {
    since: now - 10, until: now + 100, category: "learned", status: "BLOCK", limit: 50,
  });
  assert.deepEqual(learnedBlocked.map((r) => r.id), [4]);

  // Unknown category is ignored, not an error or empty result.
  const unknown = await model.getLogs("p1", {
    since: now - 10, until: now + 100, category: "bogus", limit: 50,
  });
  assert.equal(unknown.length, rows.length);

  const split = await new LogDomainAnalytics(db).getBlockSources("p1", now - 10, now + 100);
  const byCategory = new Map(split.map((r) => [r.category, r.count]));
  assert.equal(byCategory.get("external_list"), 2);
  assert.equal(byCategory.get("custom_rule"), 1);
  assert.equal(byCategory.get("learned"), 1);
  assert.equal(byCategory.get("dns_filtering"), 2);
  assert.equal(byCategory.get("manual"), 1);
  assert.equal(byCategory.get("default_policy"), 1);
  assert.equal(split.reduce((acc, r) => acc + r.count, 0), 8);

  console.log("PASS log source categories");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
