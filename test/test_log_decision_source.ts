/**
 * Query logs must show the same handling split as statistics.
 * Synthetic fixtures only. No real query data or upstream URLs.
 */

import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { NodeD1Database } from "../src/serverfull/db";
import { LogCoreModel } from "../src/models/log/core";
import { logHandlingFields, markAskedNextDns, normalizeLogHandling } from "../src/lib/decisionStats";
import type { Context } from "../src/types";

function context(partial: Partial<Context> = {}): Context {
  return partial as Context;
}

async function runTests() {
  console.log(">>> [TEST] Log decision source");

  const asked = context();
  markAskedNextDns(asked, "https://dns.nextdns.io/examplecfg/dns-query");
  assert.deepEqual(logHandlingFields(asked), {
    decision_source: "nextdns",
    nextdns_url: "https://dns.nextdns.io/examplecfg/dns-query"
  });
  assert.deepEqual(logHandlingFields(context()), {
    decision_source: "local",
    nextdns_url: null
  });

  const cachedRefusal = normalizeLogHandling({
    action: "PASS",
    reason: "Memory Cache",
    answer: "0.0.0.0",
    decision_source: null
  });
  assert.equal(cachedRefusal.action, "BLOCK");
  assert.equal(cachedRefusal.reason, "Upstream Block");
  assert.equal(cachedRefusal.decision_source, "local");

  const upstreamRefusal = normalizeLogHandling({
    action: "PASS",
    reason: "Upstream Block",
    answer: ":",
    decision_source: null
  });
  assert.equal(upstreamRefusal.action, "BLOCK");
  assert.equal(upstreamRefusal.decision_source, "nextdns");

  const historicalDecision = normalizeLogHandling({
    action: "BLOCK",
    reason: "Domain Decision",
    answer: "0.0.0.0",
    decision_source: null
  });
  assert.equal(historicalDecision.decision_source, null);

  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec(`
    CREATE TABLE logs (
      profile_id TEXT NOT NULL,
      timestamp INTEGER NOT NULL,
      id INTEGER NOT NULL,
      access_point_id TEXT,
      client_ip TEXT,
      geo_country TEXT,
      domain TEXT NOT NULL,
      record_type TEXT NOT NULL,
      protocol TEXT,
      action TEXT NOT NULL,
      reason TEXT,
      answer TEXT,
      dest_geoip TEXT,
      ecs TEXT,
      upstream TEXT,
      upstream_protocol TEXT,
      decision_source TEXT,
      nextdns_url TEXT,
      latency INTEGER,
      dest_country_code TEXT,
      dest_country TEXT,
      dest_isp TEXT,
      encrypt_version INTEGER DEFAULT 0,
      kem_key_id TEXT,
      encrypted_payload TEXT,
      PRIMARY KEY (profile_id, timestamp, id)
    );
    CREATE TABLE access_points (
      id TEXT PRIMARY KEY,
      name TEXT
    );
    CREATE TABLE kem_keys (
      id TEXT PRIMARY KEY,
      kem_ct TEXT
    );
  `);

  const model = new LogCoreModel(new NodeD1Database(sqlite));
  const now = 1_700_000_100;
  await model.insert({
    profile_id: "p1",
    timestamp: now,
    id: 1,
    client_ip: "192.0.2.10",
    geo_country: "TW",
    domain: "allowed.test",
    record_type: "A",
    action: "PASS",
    reason: "Domain Decision",
    answer: "1.2.3.4",
    decision_source: "nextdns",
    nextdns_url: "https://dns.nextdns.io/examplecfg/dns-query"
  });
  await model.insert({
    profile_id: "p1",
    timestamp: now + 1,
    id: 2,
    client_ip: "192.0.2.10",
    geo_country: "TW",
    domain: "cached.test",
    record_type: "A",
    action: "PASS",
    reason: "Memory Cache",
    answer: "0.0.0.0",
    decision_source: null,
    nextdns_url: null
  });
  await model.insert({
    profile_id: "p1",
    timestamp: now + 2,
    id: 3,
    client_ip: "192.0.2.10",
    geo_country: "TW",
    domain: "local.test",
    record_type: "A",
    action: "BLOCK",
    reason: "Domain Decision",
    answer: "0.0.0.0",
    decision_source: "local",
    nextdns_url: null
  });

  const listed = await model.getLogs("p1", { since: now - 10, until: now + 10, limit: 10 });
  const byId = new Map(listed.map((row) => [row.id, row]));
  assert.equal(byId.get(1)?.action, "PASS");
  assert.equal(byId.get(1)?.decision_source, "nextdns");
  assert.equal(byId.get(1)?.nextdns_url, "https://dns.nextdns.io/examplecfg/dns-query");
  assert.equal(byId.get(2)?.action, "BLOCK");
  assert.equal(byId.get(2)?.decision_source, "local");
  assert.equal(byId.get(3)?.decision_source, "local");

  const blocked = await model.getLogs("p1", { since: now - 10, until: now + 10, status: "BLOCK", limit: 10 });
  assert.deepEqual(blocked.map((row) => row.id).sort(), [2, 3]);

  const passed = await model.getLogs("p1", { since: now - 10, until: now + 10, status: "PASS", limit: 10 });
  assert.deepEqual(passed.map((row) => row.id), [1]);

  const askedRows = await model.getLogs("p1", { since: now - 10, until: now + 10, source: "nextdns", limit: 10 });
  assert.deepEqual(askedRows.map((row) => row.id), [1]);

  const localRows = await model.getLogs("p1", { since: now - 10, until: now + 10, source: "local", limit: 10 });
  assert.deepEqual(localRows.map((row) => row.id).sort(), [2, 3]);

  console.log("PASS log decision source");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
