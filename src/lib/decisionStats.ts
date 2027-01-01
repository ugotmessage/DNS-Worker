import { D1Database } from "@cloudflare/workers-types";
import { Context, ResolutionLog, ResolutionResult } from "../types";
import { normalizeNextDnsUrl } from "./nextdnsQuota";
import { storedAnswerIsUpstreamRefusal, wireAnswerIsUpstreamRefusal } from "./upstreamRefusal";

export type DecisionSource = "nextdns" | "local";
export type DecisionOutcome = "PASS" | "BLOCK" | "REDIRECT" | "FAIL";

export interface DecisionBreakdown {
  nextdns: { pass: number; block: number; redirect: number; fail: number };
  local: { pass: number; block: number; redirect: number; fail: number };
  recorded_since: number | null;
}

export function markAskedNextDns(context: Context | undefined, url?: string): void {
  if (!context) return;
  context.askedNextDns = true;
  const normalized = normalizeNextDnsUrl(url);
  if (normalized) context.askedNextDnsUrl = normalized;
}

export function logHandlingFields(context: Context): Pick<ResolutionLog, "decision_source" | "nextdns_url"> {
  return {
    decision_source: context.askedNextDns ? "nextdns" : "local",
    nextdns_url: context.askedNextDnsUrl || null
  };
}

export function normalizeLogHandling<T extends Pick<ResolutionLog, "action" | "reason" | "answer" | "decision_source">>(log: T): T {
  const next = { ...log };
  // Infer the handling source before rewriting a cached sinkhole reason.
  // A Memory Cache hit was handled locally even when the cached answer is a refusal.
  if (!next.decision_source) {
    if (next.reason === "Memory Cache") next.decision_source = "local";
    else if (next.reason === "Upstream Block") next.decision_source = "nextdns";
  }
  if (String(next.action || "").toUpperCase() === "PASS" && storedAnswerIsUpstreamRefusal(next.answer)) {
    next.action = "BLOCK";
    if (!next.reason || next.reason === "Memory Cache") next.reason = "Upstream Block";
  }
  return next;
}

export function decisionOutcome(result: Pick<ResolutionResult, "action" | "answer">): DecisionOutcome {
  const action = String(result.action || "PASS").toUpperCase();
  if (action === "BLOCK" || action === "REDIRECT" || action === "FAIL") return action;
  if (wireAnswerIsUpstreamRefusal(result.answer)) return "BLOCK";
  return "PASS";
}

let nextEventId = 0;
let writesSincePrune = 0;

function allocateEventId(): number {
  nextEventId = nextEventId >= 2_000_000_000 ? 1 : nextEventId + 1;
  return nextEventId;
}

export function recordDecisionEvent(context: Context, result: ResolutionResult): void {
  if (context.decisionStatRecorded) return;
  if (result.reason === "Internal Verification") return;
  if (!context.ctx || typeof context.ctx.waitUntil !== "function" || !context.env?.DB) return;
  context.decisionStatRecorded = true;
  const source: DecisionSource = context.askedNextDns ? "nextdns" : "local";
  const outcome = decisionOutcome(result);
  const timestamp = Math.floor(Date.now() / 1000);
  const id = allocateEventId();
  const prune = writesSincePrune >= 200;
  if (prune) writesSincePrune = 0;
  else writesSincePrune += 1;
  context.ctx.waitUntil((async () => {
    try {
      await context.env.DB.prepare(`
        INSERT INTO decision_events (profile_id, timestamp, id, access_point_id, source, outcome)
        VALUES (?, ?, ?, ?, ?, ?)
      `).bind(context.profileId, timestamp, id, context.accessPointId || "", source, outcome).run();
      if (prune) {
        const cutoff = timestamp - 32 * 86400;
        await context.env.DB.prepare("DELETE FROM decision_events WHERE timestamp < ?").bind(cutoff).run();
      }
    } catch {
      // Statistics must not change the DNS answer.
    }
  })());
}

function emptySide() {
  return { pass: 0, block: 0, redirect: 0, fail: 0 };
}

export async function readDecisionBreakdown(
  db: D1Database,
  profileId: string,
  since: number,
  until: number,
  accessPointId?: string
): Promise<DecisionBreakdown> {
  const breakdown: DecisionBreakdown = {
    nextdns: emptySide(),
    local: emptySide(),
    recorded_since: null
  };
  try {
    const first = await db.prepare(
      "SELECT MIN(timestamp) AS ts FROM decision_events WHERE profile_id = ?"
    ).bind(profileId).first<{ ts: number | null }>();
    breakdown.recorded_since = first?.ts ?? null;

    let sql = `
      SELECT source, outcome, COUNT(*) AS n
      FROM decision_events
      WHERE profile_id = ? AND timestamp >= ? AND timestamp <= ?
    `;
    const params: (string | number)[] = [profileId, since, until];
    if (accessPointId) {
      sql += " AND access_point_id = ?";
      params.push(accessPointId);
    }
    sql += " GROUP BY source, outcome";
    const { results } = await db.prepare(sql).bind(...params).all<{ source: string; outcome: string; n: number }>();
    for (const row of results || []) {
      const side = row.source === "nextdns" ? breakdown.nextdns : row.source === "local" ? breakdown.local : null;
      if (!side) continue;
      const count = Number(row.n) || 0;
      if (row.outcome === "PASS") side.pass += count;
      else if (row.outcome === "BLOCK") side.block += count;
      else if (row.outcome === "REDIRECT") side.redirect += count;
      else if (row.outcome === "FAIL") side.fail += count;
    }
  } catch {
    return breakdown;
  }
  return breakdown;
}
