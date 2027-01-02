/**
 * Filtering asked-ratio + month usage projection math. Synthetic fixtures.
 */

import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { NodeD1Database } from "../src/serverfull/db";
import { projectMonthUsage, readFilteringEstimate } from "../src/lib/filteringEstimate";
import { taipeiMonthBounds } from "../src/lib/nextdnsQuota";

const DAY = 86400;
// January 2027, Asia/Taipei month bounds.
const bounds = taipeiMonthBounds(new Date(Date.UTC(2027, 0, 15)));

async function runTests() {
  console.log(">>> [TEST] Filtering estimate");

  // Mid-month, steady rate: 15 days elapsed, 150k used, last7 = 70k.
  const mid = projectMonthUsage({
    used: 150_000, limit: 300_000, last7Count: 70_000, sampleDays: 7,
    monthStartSec: bounds.start, monthEndSec: bounds.end,
    nowSec: bounds.start + 15 * DAY,
  });
  assert.equal(Math.round(mid.monthAvgDaily), 10_000);
  assert.equal(Math.round(mid.last7AvgDaily), 10_000);
  assert.equal(Math.round(mid.projected), 310_000);
  assert.equal(mid.risk, "over");
  assert.ok(mid.exhaustAt && mid.exhaustAt <= bounds.end);

  // Recent rate dropped (e.g. after subscribing an external list):
  // headline projection follows last-7-days, not the month average.
  const dropped = projectMonthUsage({
    used: 150_000, limit: 300_000, last7Count: 14_000, sampleDays: 7,
    monthStartSec: bounds.start, monthEndSec: bounds.end,
    nowSec: bounds.start + 15 * DAY,
  });
  assert.equal(Math.round(dropped.projectedByMonthAvg), 310_000);
  assert.equal(Math.round(dropped.projected), 182_000);
  assert.equal(dropped.risk, "within");
  assert.equal(dropped.exhaustAt, null);

  // Near quota: projected 85% of limit.
  const near = projectMonthUsage({
    used: 200_000, limit: 300_000, last7Count: 24_500, sampleDays: 7,
    monthStartSec: bounds.start, monthEndSec: bounds.end,
    nowSec: bounds.start + 15 * DAY,
  });
  assert.equal(Math.round(near.projected), 256_000);
  assert.equal(near.risk, "near");

  // Month start, tiny sample: falls back to month average, sample reported.
  const early = projectMonthUsage({
    used: 2_000, limit: 300_000, last7Count: 2_000, sampleDays: 0.5,
    monthStartSec: bounds.start, monthEndSec: bounds.end,
    nowSec: bounds.start + 12 * 3600,
  });
  assert.equal(early.sampleDays, 0.5);
  assert.equal(Math.round(early.monthAvgDaily), 4_000);
  assert.ok(early.projected > 100_000 && early.projected < 140_000);

  // No data at all: unknown risk, no fake projection confidence.
  const empty = projectMonthUsage({
    used: 0, limit: 300_000, last7Count: 0, sampleDays: 0,
    monthStartSec: bounds.start, monthEndSec: bounds.end,
    nowSec: bounds.start + 3 * DAY,
  });
  assert.equal(empty.risk, "unknown");
  assert.equal(empty.projected, 0);
  assert.equal(empty.exhaustAt, null);

  // Already over the limit.
  const over = projectMonthUsage({
    used: 310_000, limit: 300_000, last7Count: 70_000, sampleDays: 7,
    monthStartSec: bounds.start, monthEndSec: bounds.end,
    nowSec: bounds.start + 20 * DAY,
  });
  assert.equal(over.risk, "over");
  assert.equal(over.exhaustAt, bounds.start + 20 * DAY);

  // End-to-end ratio + usage from synthetic logs/visits.
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec(`
    CREATE TABLE logs (
      profile_id TEXT, timestamp INTEGER, action TEXT, reason TEXT,
      decision_source TEXT, access_point_id TEXT
    );
    CREATE TABLE nextdns_upstream_visits (
      profile_id TEXT, timestamp INTEGER, id INTEGER, upstream_url TEXT
    );
  `);
  const db = new NodeD1Database(sqlite);
  const now = bounds.start + 15 * DAY;
  const insertLog = sqlite.prepare(
    "INSERT INTO logs (profile_id, timestamp, action, reason, decision_source, access_point_id) VALUES ('p1', ?, ?, ?, ?, NULL)"
  );
  // 100 queries in range: 20 asked, 50 external list, 20 learned, 10 legacy unknown.
  for (let i = 0; i < 20; i++) insertLog.run(now - 3600 + i, "BLOCK", "Domain Decision: DNS Filtering", "nextdns");
  for (let i = 0; i < 50; i++) insertLog.run(now - 3600 + i, "BLOCK", "External List: ads.test", "local");
  for (let i = 0; i < 20; i++) insertLog.run(now - 3600 + i, "PASS", "Domain Decision Allow: Learned", "local");
  for (let i = 0; i < 10; i++) insertLog.run(now - 3600 + i, "PASS", "Upstream Resolved", null);
  // Park pattern: legacy rows handled locally but with the ambiguous old
  // "Domain Decision" reason (classifies dns_filtering). They must land in
  // legacy, never in the local split, or the split contradicts the ratio.
  for (let i = 0; i < 30; i++) insertLog.run(now - 3600 + i, "BLOCK", "Domain Decision", "local");
  const insertVisit = sqlite.prepare(
    "INSERT INTO nextdns_upstream_visits (profile_id, timestamp, id, upstream_url) VALUES ('p1', ?, ?, 'https://dns.nextdns.io/abc123')"
  );
  // 15,000 visits this month, 7,000 of them in the last 7 days.
  for (let i = 0; i < 8_000; i++) insertVisit.run(bounds.start + i * 60, i);
  for (let i = 0; i < 7_000; i++) insertVisit.run(now - 6 * DAY + i * 60, 10_000 + i);

  const estimate = await readFilteringEstimate(db, "p1", now - 86400, now, undefined, null, now);
  assert.equal(estimate.ratio.total, 130);
  assert.equal(estimate.ratio.asked, 20);
  assert.ok(Math.abs(estimate.ratio.askedPct - (20 / 130) * 100) < 1e-9);
  assert.equal(estimate.ratio.legacy, 40);
  assert.equal(estimate.ratio.unknown, 40);
  const local = new Map(estimate.ratio.localByCategory.map((r) => [r.category, r.count]));
  assert.equal(local.get("external_list"), 50);
  assert.equal(local.get("learned"), 20);
  assert.equal(local.has("dns_filtering"), false);
  // Numbers must add up: asked + local split + legacy === total.
  const localSum = estimate.ratio.localByCategory.reduce((acc, r) => acc + r.count, 0);
  assert.equal(estimate.ratio.asked + localSum + estimate.ratio.legacy, estimate.ratio.total);
  assert.equal(estimate.usage.used, 15_000);
  assert.equal(estimate.usage.limit, 300_000);
  assert.equal(estimate.usage.limitSource, "free_limit");
  assert.equal(estimate.usage.urlCount, 1);
  assert.ok(estimate.usage.sampleDays >= 6 && estimate.usage.sampleDays <= 7);
  assert.equal(estimate.usage.risk, "within");
  // Per-URL projection joins the visits table by URL.
  assert.equal(estimate.usage.perUrl.length, 1);
  assert.equal(estimate.usage.perUrl[0].upstream_url, "https://dns.nextdns.io/abc123");
  assert.equal(estimate.usage.perUrl[0].used, 15_000);
  assert.equal(estimate.usage.perUrl[0].limit, 300_000);
  assert.ok(estimate.usage.perUrl[0].projected > 15_000);

  // Configured budget wins over the free limit.
  const budgeted = await readFilteringEstimate(db, "p1", now - 86400, now, undefined, 20_000, now);
  assert.equal(budgeted.usage.limit, 20_000);
  assert.equal(budgeted.usage.limitSource, "budget");
  assert.equal(budgeted.usage.risk, "over");

  console.log("PASS filtering estimate");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
