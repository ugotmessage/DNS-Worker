/**
 * @file filteringEstimate.ts
 * @description "How much still needs DNS filtering (NextDNS), and will this
 * month's filtering usage exceed the quota?" for the statistics page.
 *
 * Two different numbers, kept separate on purpose:
 * - Asked ratio: share of queries in the selected range that were actually
 *   sent to DNS filtering (unknown domains not settled by cache, custom
 *   rules, external lists, or learned verdicts), from raw logs.
 * - Usage estimate: filtering queries actually sent this month (failover
 *   second asks and health probes included, because they consume quota),
 *   projected to month end from the month-to-date and last-7-days rates.
 *   It is a moving estimate, not a guarantee.
 */

import { D1Database } from "@cloudflare/workers-types";
import { logSourceCaseSql } from "./logSource";
import { taipeiMonthBounds, taipeiMonthKey, NEXTDNS_MONTHLY_QUERY_LIMIT } from "./nextdnsQuota";

export type EstimateRisk = "within" | "near" | "over" | "unknown";

export interface MonthProjection {
  used: number;
  limit: number;
  /** Days elapsed in the month so far (fractional, at least the sample). */
  elapsedDays: number;
  remainingDays: number;
  monthAvgDaily: number;
  last7AvgDaily: number;
  /** Days of visit data backing the last-7-days rate. */
  sampleDays: number;
  projectedByMonthAvg: number;
  projectedByLast7: number;
  /** Headline projection: last-7-days rate when sampled, else month average. */
  projected: number;
  risk: EstimateRisk;
  /** Unix seconds when the limit is projected to run out, if within month. */
  exhaustAt: number | null;
}

/**
 * Project month-end filtering usage from month-to-date usage and the
 * last-7-days daily rate. Pure function; `nowSec` is injectable for tests.
 */
export function projectMonthUsage(input: {
  used: number;
  limit: number;
  last7Count: number;
  sampleDays: number;
  monthStartSec: number;
  monthEndSec: number;
  nowSec: number;
}): MonthProjection {
  const { used, limit, last7Count, monthStartSec, monthEndSec, nowSec } = input;
  const sampleDays = Math.max(0, Math.min(7, input.sampleDays));
  const elapsedDays = Math.max(0, (nowSec - monthStartSec) / 86400);
  const remainingDays = Math.max(0, (monthEndSec + 1 - nowSec) / 86400);
  const monthAvgDaily = elapsedDays > 0 ? used / elapsedDays : 0;
  const last7AvgDaily = sampleDays > 0 ? last7Count / sampleDays : 0;
  const projectedByMonthAvg = used + monthAvgDaily * remainingDays;
  const projectedByLast7 = used + last7AvgDaily * remainingDays;
  const projected = sampleDays >= 1 ? projectedByLast7 : projectedByMonthAvg;

  let risk: EstimateRisk = "unknown";
  if (limit > 0 && (used > 0 || sampleDays > 0)) {
    if (projected > limit) risk = "over";
    else if (projected >= limit * 0.8) risk = "near";
    else risk = "within";
  }

  const rate = sampleDays >= 1 ? last7AvgDaily : monthAvgDaily;
  let exhaustAt: number | null = null;
  if (limit > 0 && rate > 0 && used < limit) {
    const exhaust = nowSec + ((limit - used) / rate) * 86400;
    if (exhaust <= monthEndSec) exhaustAt = Math.floor(exhaust);
  } else if (limit > 0 && used >= limit) {
    exhaustAt = nowSec;
  }

  return {
    used,
    limit,
    elapsedDays,
    remainingDays,
    monthAvgDaily,
    last7AvgDaily,
    sampleDays,
    projectedByMonthAvg,
    projectedByLast7,
    projected,
    risk,
    exhaustAt,
  };
}

export interface FilteringEstimate {
  /** Asked-ratio over the selected statistics range, from raw logs. */
  ratio: {
    total: number;
    asked: number;
    askedPct: number;
    /** Rows whose handling source was never recorded (legacy logs). */
    unknown: number;
    /**
     * Legacy rows that cannot be split after the fact: handling never
     * recorded, or handled locally but with an ambiguous old reason
     * ("Domain Decision" predates the learned/live path marker, so it
     * classifies as dns_filtering while decision_source says local).
     * Kept out of localByCategory so the split never contradicts the
     * asked ratio: asked + local + legacy === total.
     */
    legacy: number;
    /** Locally handled rows split by source category (truly local only). */
    localByCategory: Array<{ category: string; count: number }>;
  };
  usage: MonthProjection & {
    month: string;
    /** "budget" = configured monthly_budget, "free_limit" = NextDNS free quota. */
    limitSource: "budget" | "free_limit";
    /** Distinct filtering URLs seen this month (each has its own free quota). */
    urlCount: number;
    /** Per-URL month projection, joined to the URL visits table by URL. */
    perUrl: Array<{ upstream_url: string } & MonthProjection>;
  };
}

/**
 * Read the asked-ratio (selected range, raw logs; bounded by log retention)
 * and the month usage projection (actual sent filtering queries) for a profile.
 */
export async function readFilteringEstimate(
  db: D1Database,
  profileId: string,
  since: number,
  until: number,
  accessPointId: string | undefined,
  monthlyBudget: number | null | undefined,
  nowSec: number = Math.floor(Date.now() / 1000)
): Promise<FilteringEstimate> {
  const ratio: FilteringEstimate["ratio"] = {
    total: 0,
    asked: 0,
    askedPct: 0,
    unknown: 0,
    legacy: 0,
    localByCategory: [],
  };
  // Categories that are unambiguously handled on this side. dns_filtering
  // and other under decision_source=local are legacy ambiguity, not local.
  const LOCAL_CATEGORIES = new Set([
    "external_list", "custom_rule", "learned", "manual",
    "default_policy", "paused", "cache",
  ]);
  try {
    const params: (string | number)[] = [profileId, since, until];
    let apClause = "";
    if (accessPointId) {
      apClause = " AND access_point_id = ?";
      params.push(accessPointId);
    }
    const { results } = await db.prepare(`
      SELECT decision_source AS handling,
             ${logSourceCaseSql("reason")} AS category,
             COUNT(*) AS n
      FROM logs
      WHERE profile_id = ? AND timestamp >= ? AND timestamp <= ?${apClause}
      GROUP BY handling, category
    `).bind(...params).all<{ handling: string | null; category: string; n: number }>();
    const localMap = new Map<string, number>();
    for (const row of results || []) {
      const n = Number(row.n) || 0;
      ratio.total += n;
      if (row.handling === "nextdns") ratio.asked += n;
      else if (row.handling === "local" && LOCAL_CATEGORIES.has(row.category)) {
        localMap.set(row.category, (localMap.get(row.category) || 0) + n);
      } else ratio.legacy += n;
    }
    ratio.unknown = ratio.legacy;
    ratio.localByCategory = Array.from(localMap.entries())
      .map(([category, count]) => ({ category, count }))
      .sort((a, b) => b.count - a.count);
    ratio.askedPct = ratio.total > 0 ? (ratio.asked / ratio.total) * 100 : 0;
  } catch {
    // Logs table may not exist on very old DBs; ratio stays zeroed.
  }

  const bounds = taipeiMonthBounds(new Date(nowSec * 1000));
  let used = 0;
  let last7Count = 0;
  let sampleDays = 0;
  let urlCount = 0;
  const perUrlVisits = new Map<string, { used: number; last7: number; firstTs: number | null }>();
  try {
    const monthRow = await db.prepare(`
      SELECT COUNT(*) AS n, COUNT(DISTINCT upstream_url) AS urls
      FROM nextdns_upstream_visits
      WHERE profile_id = ? AND timestamp >= ? AND timestamp <= ?
    `).bind(profileId, bounds.start, Math.min(bounds.end, nowSec))
      .first<{ n: number; urls: number }>();
    used = Number(monthRow?.n || 0);
    urlCount = Number(monthRow?.urls || 0);

    const last7Start = nowSec - 7 * 86400;
    const last7Row = await db.prepare(`
      SELECT COUNT(*) AS n, MIN(timestamp) AS first_ts
      FROM nextdns_upstream_visits
      WHERE profile_id = ? AND timestamp >= ? AND timestamp <= ?
    `).bind(profileId, last7Start, nowSec)
      .first<{ n: number; first_ts: number | null }>();
    last7Count = Number(last7Row?.n || 0);
    if (last7Row?.first_ts) {
      // Sample span: from the first visit in the window (or window start,
      // whichever later data supports) to now, capped at 7 days. When the
      // month started inside the window, the month start bounds the sample.
      const sampleStart = Math.max(last7Start, Math.min(last7Row.first_ts, bounds.start));
      sampleDays = Math.max(0, Math.min(7, (nowSec - sampleStart) / 86400));
      if (last7Count > 0 && sampleDays < 1 / 24) sampleDays = 1 / 24;
    }

    const perUrlRows = await db.prepare(`
      SELECT upstream_url AS url,
             SUM(CASE WHEN timestamp >= ? THEN 1 ELSE 0 END) AS month_n,
             SUM(CASE WHEN timestamp >= ? THEN 1 ELSE 0 END) AS last7_n,
             MIN(CASE WHEN timestamp >= ? THEN timestamp END) AS first_ts
      FROM nextdns_upstream_visits
      WHERE profile_id = ? AND timestamp >= ? AND timestamp <= ?
      GROUP BY upstream_url
    `).bind(bounds.start, last7Start, last7Start, profileId, Math.min(bounds.start, last7Start), nowSec)
      .all<{ url: string; month_n: number; last7_n: number; first_ts: number | null }>();
    for (const row of perUrlRows.results || []) {
      if (!row.url) continue;
      perUrlVisits.set(row.url, {
        used: Number(row.month_n) || 0,
        last7: Number(row.last7_n) || 0,
        firstTs: row.first_ts ?? null,
      });
    }
  } catch {
    // Visits table may not exist on very old DBs; usage stays zeroed.
  }

  const hasBudget = typeof monthlyBudget === "number" && monthlyBudget > 0;
  const limit = hasBudget
    ? monthlyBudget
    : NEXTDNS_MONTHLY_QUERY_LIMIT * Math.max(1, urlCount);
  const projection = projectMonthUsage({
    used,
    limit,
    last7Count,
    sampleDays,
    monthStartSec: bounds.start,
    monthEndSec: bounds.end,
    nowSec,
  });

  const perUrl = Array.from(perUrlVisits.entries()).map(([url, v]) => {
    let urlSampleDays = 0;
    if (v.firstTs) {
      const sampleStart = Math.max(nowSec - 7 * 86400, Math.min(v.firstTs, bounds.start));
      urlSampleDays = Math.max(0, Math.min(7, (nowSec - sampleStart) / 86400));
      if (v.last7 > 0 && urlSampleDays < 1 / 24) urlSampleDays = 1 / 24;
    }
    return {
      upstream_url: url,
      ...projectMonthUsage({
        used: v.used,
        // Each URL carries its own free quota; a configured budget is a
        // total across URLs and stays on the aggregate row.
        limit: NEXTDNS_MONTHLY_QUERY_LIMIT,
        last7Count: v.last7,
        sampleDays: urlSampleDays,
        monthStartSec: bounds.start,
        monthEndSec: bounds.end,
        nowSec,
      }),
    };
  }).sort((a, b) => b.used - a.used);

  return {
    ratio,
    usage: {
      ...projection,
      month: taipeiMonthKey(new Date(nowSec * 1000)),
      limitSource: hasBudget ? "budget" : "free_limit",
      urlCount,
      perUrl,
    },
  };
}
