/**
 * Per-URL NextDNS visit counts for the selected statistics range.
 * Synthetic URLs only.
 */

import assert from "node:assert/strict";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { NodeD1Database, runMigrations } from "../src/serverfull/db";
import {
  readNextDnsUrlStats,
  recordNextDnsQuery,
  taipeiMonthKey
} from "../src/lib/nextdnsQuota";

const FIRST = "https://dns.nextdns.io/abc123";
const SECOND = "https://dns.nextdns.io/def456";

async function runTests() {
  console.log(">>> [TEST] NextDNS visits by upstream URL");

  const sqlite = new DatabaseSync(":memory:");
  runMigrations(sqlite, path.join(process.cwd(), "migrations"));
  const db = new NodeD1Database(sqlite);
  const now = Math.floor(Date.now() / 1000);
  sqlite.prepare(
    "INSERT INTO users (id, username, hashed_password, role, created_at) VALUES (?, ?, ?, ?, ?)"
  ).run("owner", "owner", "hash", "user", now);
  sqlite.prepare(
    "INSERT INTO profiles (id, name, settings, owner_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).run("p1", "p1", "{}", "owner", now, now);

  await recordNextDnsQuery(db as never, "p1", FIRST);
  await recordNextDnsQuery(db as never, "p1", FIRST);
  await recordNextDnsQuery(db as never, "p1", SECOND);
  await recordNextDnsQuery(db as never, "p1", "https://dns.google/dns-query");

  sqlite.prepare(
    "UPDATE nextdns_upstream_visits SET timestamp = ? WHERE upstream_url = ?"
  ).run(now - 7200, SECOND);

  const stats = await readNextDnsUrlStats(db as never, "p1", now - 600, now + 10, FIRST);
  assert.equal(stats.month, taipeiMonthKey());
  const first = stats.urls.find((row) => row.upstream_url === FIRST);
  const second = stats.urls.find((row) => row.upstream_url === SECOND);
  assert.ok(first);
  assert.ok(second);
  assert.equal(first?.range_visits, 2);
  assert.equal(first?.month_visits, 2);
  assert.equal(second?.range_visits, 0);
  assert.equal(second?.month_visits, 1);
  assert.equal(stats.urls.some((row) => row.upstream_url.includes("dns.google")), false);
  assert.ok(stats.recorded_since);

  console.log("   ✓ each NextDNS URL keeps its own range and month visit counts");
}

runTests().catch((error) => {
  console.error(error);
  process.exit(1);
});
