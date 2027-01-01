/**
 * Upstream sinkhole answers must count as blocked in logs and analytics.
 * Synthetic fixtures only. No real query data.
 */

import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { NodeD1Database } from "../src/serverfull/db";
import { LogAnalyticsModel } from "../src/models/log/analytics";
import { LogAggregationModel } from "../src/models/log/aggregation";
import { buildProfileHourlyRollupStatements } from "../src/models/log/aggregation/sqlRollups";
import {
  storedAnswerIsUpstreamRefusal,
  upstreamRefusalSql,
  wireAnswerIsUpstreamRefusal
} from "../src/lib/upstreamRefusal";
import { buildDNSQuery, buildResponse, buildResponseMulti } from "../src/utils/dns";

function packet(domain: string, type: string, value: string | null, rcode = 0): Uint8Array {
  const query = buildDNSQuery(domain, type);
  if (rcode !== 0 || value === null) return buildResponseMulti(query, [], rcode);
  return buildResponse(query, type, value, 60, 0);
}

/** Standard all-zero AAAA answer. The test encoder writes `::` incorrectly, so this uses wire bytes. */
function zeroAaaaPacket(domain: string): Uint8Array {
  const query = buildDNSQuery(domain, "AAAA");
  const response = buildResponseMulti(query, [], 0);
  const answer = new Uint8Array(response.length + 16 + 12);
  answer.set(response);
  answer[6] = 0;
  answer[7] = 1;
  let offset = response.length;
  answer[offset++] = 0xc0;
  answer[offset++] = 0x0c;
  answer[offset++] = 0;
  answer[offset++] = 28;
  answer[offset++] = 0;
  answer[offset++] = 1;
  answer[offset++] = 0;
  answer[offset++] = 0;
  answer[offset++] = 0;
  answer[offset++] = 60;
  answer[offset++] = 0;
  answer[offset++] = 16;
  return answer;
}

async function runTests() {
  console.log(">>> [TEST] Upstream refusal statistics");

  assert.equal(wireAnswerIsUpstreamRefusal(packet("ads.test", "A", "0.0.0.0")), true);
  assert.equal(wireAnswerIsUpstreamRefusal(packet("ads.test", "AAAA", "::1")), true);
  assert.equal(wireAnswerIsUpstreamRefusal(zeroAaaaPacket("ads.test")), true);
  assert.equal(wireAnswerIsUpstreamRefusal(packet("ok.test", "A", "1.2.3.4")), false);
  assert.equal(wireAnswerIsUpstreamRefusal(packet("missing.test", "A", null, 3)), false);

  assert.equal(storedAnswerIsUpstreamRefusal("0.0.0.0"), true);
  assert.equal(storedAnswerIsUpstreamRefusal(":"), true);
  assert.equal(storedAnswerIsUpstreamRefusal("alias.test, 0.0.0.0"), true);
  assert.equal(storedAnswerIsUpstreamRefusal("0.0.0.0, 1.2.3.4"), false);
  assert.equal(storedAnswerIsUpstreamRefusal("1.2.3.4"), false);
  assert.equal(storedAnswerIsUpstreamRefusal(""), false);

  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec(`
    CREATE TABLE logs (
      profile_id TEXT NOT NULL,
      timestamp INTEGER NOT NULL,
      id INTEGER NOT NULL,
      domain TEXT NOT NULL,
      record_type TEXT NOT NULL,
      action TEXT NOT NULL,
      answer TEXT,
      access_point_id TEXT
    );
    CREATE TABLE user_log_keys (
      profile_id TEXT NOT NULL,
      public_key TEXT,
      is_active INTEGER
    );
    CREATE TABLE hourly_rollups (
      profile_id TEXT NOT NULL,
      metric_type TEXT NOT NULL,
      hour_timestamp INTEGER NOT NULL,
      key TEXT NOT NULL,
      sub_key TEXT NOT NULL DEFAULT '',
      access_point_id TEXT NOT NULL DEFAULT '',
      count INTEGER NOT NULL DEFAULT 1,
      PRIMARY KEY (profile_id, metric_type, hour_timestamp, key, sub_key, access_point_id)
    );
  `);

  const samples = [
    ["0.0.0.0", 1],
    ["alias.test, 0.0.0.0", 1],
    [":", 1],
    ["::", 1],
    ["1.2.3.4", 0],
    ["0.0.0.0, 1.2.3.4", 0],
    ["", 0]
  ] as const;
  for (const [answer, expected] of samples) {
    const row = sqlite.prepare(`SELECT CASE WHEN ${upstreamRefusalSql("answer")} THEN 1 ELSE 0 END AS hit FROM (SELECT ? AS answer)`).get(answer) as { hit: number };
    assert.equal(row.hit, expected, `SQL refusal mismatch for sample answer`);
  }

  const hour = 1_700_000_000 - (1_700_000_000 % 3600);
  const insert = sqlite.prepare(
    "INSERT INTO logs (profile_id, timestamp, id, domain, record_type, action, answer, access_point_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
  );
  insert.run("p1", hour + 10, 1, "allowed.test", "A", "PASS", "1.2.3.4", "ap1");
  insert.run("p1", hour + 20, 2, "ads.test", "A", "PASS", "0.0.0.0", "ap1");
  insert.run("p1", hour + 30, 3, "local-block.test", "A", "BLOCK", "0.0.0.0", "ap1");
  sqlite.prepare(
    "INSERT INTO hourly_rollups (profile_id, metric_type, hour_timestamp, key, sub_key, access_point_id, count) VALUES (?, 'action', ?, ?, '', 'ap1', ?)"
  ).run("p1", hour, "PASS", 2);
  sqlite.prepare(
    "INSERT INTO hourly_rollups (profile_id, metric_type, hour_timestamp, key, sub_key, access_point_id, count) VALUES (?, 'action', ?, ?, '', 'ap1', ?)"
  ).run("p1", hour, "BLOCK", 1);

  const db = new NodeD1Database(sqlite);
  const analytics = new LogAnalyticsModel(db as never, new LogAggregationModel(db as never));
  const summary = await analytics.getSummary("p1", hour, hour + 3599);
  const pass = summary.find((row) => row.action === "PASS")?.count || 0;
  const block = summary.find((row) => row.action === "BLOCK")?.count || 0;
  assert.equal(pass, 1, "allowed upstream answers stay PASS");
  assert.equal(block, 2, "DNS Worker blocks and upstream sinkholes both count as BLOCK");

  const topBlocked = await analytics.getTopBlocked("p1", hour, hour + 3599);
  const blockedDomains = topBlocked.map((row) => row.domain).sort();
  assert.deepEqual(blockedDomains, ["ads.test", "local-block.test"]);

  const topAllowed = await analytics.getTopAllowed("p1", hour, hour + 3599);
  assert.deepEqual(topAllowed.map((row) => row.domain), ["allowed.test"]);

  sqlite.exec("DELETE FROM hourly_rollups WHERE metric_type = 'action'");
  const rebuilt = buildProfileHourlyRollupStatements(db as never, "p1", hour, hour + 3600, false, 1);
  for (const statement of rebuilt) await statement.run();
  const rebuiltActions = sqlite.prepare(
    "SELECT key, count FROM hourly_rollups WHERE profile_id = 'p1' AND metric_type = 'action' ORDER BY key"
  ).all() as { key: string; count: number }[];
  assert.deepEqual(
    rebuiltActions.map((row) => ({ key: row.key, count: Number(row.count) })),
    [
      { key: "BLOCK", count: 1 },
      { key: "PASS", count: 2 }
    ]
  );
  const rebuiltSummary = await analytics.getSummary("p1", hour, hour + 3599);
  assert.equal(rebuiltSummary.find((row) => row.action === "PASS")?.count || 0, 1);
  assert.equal(rebuiltSummary.find((row) => row.action === "BLOCK")?.count || 0, 2);

  console.log("   ✓ sinkhole answers count as blocked without treating NXDOMAIN as a refusal");
}

runTests().catch((error) => {
  console.error(error);
  process.exit(1);
});
