import { D1Database } from "@cloudflare/workers-types";
import { fingerprintClassifierConfig } from "./domainDecisions/fingerprint";

/** NextDNS free plans stop filtering after about 300,000 queries in a month. */
export const NEXTDNS_MONTHLY_QUERY_LIMIT = 300_000;

export interface NextDnsQuotaStatus {
  tracked: boolean;
  month: string;
  used: number;
  limit: number;
  remaining: number;
  guard_active: boolean;
}

export interface NextDnsUrlStat {
  upstream_url: string;
  range_visits: number;
  month_visits: number;
  limit: number;
  remaining: number;
}

export interface NextDnsUrlStats {
  month: string;
  limit: number;
  recorded_since: number | null;
  urls: NextDnsUrlStat[];
}

export interface NextDnsQuotaScope {
  db: D1Database;
  profileId: string;
}

export function taipeiMonthKey(now = new Date()): string {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Taipei",
    year: "numeric",
    month: "2-digit"
  }).formatToParts(now);
  const year = parts.find((part) => part.type === "year")?.value || "1970";
  const month = parts.find((part) => part.type === "month")?.value || "01";
  return `${year}-${month}`;
}

export function normalizeNextDnsUrl(raw: string | null | undefined): string {
  const value = String(raw || "").trim();
  if (!value) return "";
  const withScheme = value.includes("://") ? value : `https://${value}`;
  try {
    const parsed = new URL(withScheme);
    const host = parsed.hostname.replace(/\.+$/, "").toLowerCase();
    const path = parsed.pathname.replace(/\/+$/, "");
    if (host === "dns.nextdns.io" && path && path !== "/") {
      return `https://dns.nextdns.io${path}`;
    }
    if (host.endsWith(".dns.nextdns.io")) {
      return `https://${host}${path && path !== "/" ? path : ""}`;
    }
  } catch {
    return "";
  }
  return "";
}

export function isNextDnsUrl(raw: string | null | undefined): boolean {
  return Boolean(normalizeNextDnsUrl(raw));
}

export function nextDnsUrlFromSettings(settings: { upstream?: string[]; domain_decisions?: { classifier_url?: string } } | null | undefined): string {
  const classifier = normalizeNextDnsUrl(settings?.domain_decisions?.classifier_url);
  if (classifier) return classifier;
  const upstream = Array.isArray(settings?.upstream) ? settings?.upstream[0] : "";
  return normalizeNextDnsUrl(upstream);
}

let nextVisitId = 0;
let visitsSincePrune = 0;

function allocateVisitId(): number {
  nextVisitId = nextVisitId >= 2_000_000_000 ? 1 : nextVisitId + 1;
  return nextVisitId;
}

export function taipeiMonthBounds(now = new Date()): { start: number; end: number } {
  const month = taipeiMonthKey(now);
  const year = Number(month.slice(0, 4));
  const monthIndex = Number(month.slice(5, 7));
  const start = Math.floor(Date.UTC(year, monthIndex - 1, 1, -8, 0, 0) / 1000);
  const end = Math.floor(Date.UTC(year, monthIndex, 1, -8, 0, 0) / 1000) - 1;
  return { start, end };
}

export async function recordNextDnsQuery(
  db: D1Database,
  profileId: string,
  url: string
): Promise<void> {
  const normalized = normalizeNextDnsUrl(url);
  if (!normalized || !profileId) return;
  const configFp = await fingerprintClassifierConfig(normalized);
  const month = taipeiMonthKey();
  const now = Math.floor(Date.now() / 1000);
  const visitId = allocateVisitId();
  const prune = visitsSincePrune >= 200;
  if (prune) visitsSincePrune = 0;
  else visitsSincePrune += 1;
  try {
    await db.prepare(`
      INSERT INTO nextdns_query_counters (profile_id, config_fp, month_key, query_count, updated_at)
      VALUES (?, ?, ?, 1, ?)
      ON CONFLICT (profile_id, config_fp, month_key)
      DO UPDATE SET query_count = query_count + 1, updated_at = excluded.updated_at
    `).bind(profileId, configFp, month, now).run();
    await db.prepare(`
      INSERT INTO nextdns_upstream_visits (profile_id, timestamp, id, upstream_url)
      VALUES (?, ?, ?, ?)
    `).bind(profileId, now, visitId, normalized).run();
    if (prune) {
      const cutoff = now - 40 * 86400;
      await db.prepare("DELETE FROM nextdns_upstream_visits WHERE timestamp < ?").bind(cutoff).run();
    }
  } catch {
    // Quota accounting must not break DNS answers.
  }
}

export async function readNextDnsQuota(
  db: D1Database,
  profileId: string,
  url: string
): Promise<NextDnsQuotaStatus> {
  const month = taipeiMonthKey();
  const normalized = normalizeNextDnsUrl(url);
  if (!normalized) {
    return { tracked: false, month, used: 0, limit: NEXTDNS_MONTHLY_QUERY_LIMIT, remaining: NEXTDNS_MONTHLY_QUERY_LIMIT, guard_active: false };
  }
  const configFp = await fingerprintClassifierConfig(normalized);
  let used = 0;
  try {
    const row = await db.prepare(`
      SELECT query_count AS n FROM nextdns_query_counters
      WHERE profile_id = ? AND config_fp = ? AND month_key = ?
    `).bind(profileId, configFp, month).first<{ n: number }>();
    used = Number(row?.n || 0);
  } catch {
    used = 0;
  }
  const remaining = Math.max(0, NEXTDNS_MONTHLY_QUERY_LIMIT - used);
  return {
    tracked: true,
    month,
    used,
    limit: NEXTDNS_MONTHLY_QUERY_LIMIT,
    remaining,
    guard_active: false
  };
}

export async function nextDnsQuotaGuardActive(
  db: D1Database,
  profileId: string,
  url: string
): Promise<boolean> {
  void db;
  void profileId;
  void url;
  // Visit counts are recorded for statistics. Reaching the monthly figure does not stop lookups.
  return false;
}

export async function readNextDnsUrlStats(
  db: D1Database,
  profileId: string,
  since: number,
  until: number,
  currentUrl: string
): Promise<NextDnsUrlStats> {
  const month = taipeiMonthKey();
  const bounds = taipeiMonthBounds();
  const stats: NextDnsUrlStats = {
    month,
    limit: NEXTDNS_MONTHLY_QUERY_LIMIT,
    recorded_since: null,
    urls: []
  };
  const current = normalizeNextDnsUrl(currentUrl);
  try {
    const first = await db.prepare(
      "SELECT MIN(timestamp) AS ts FROM nextdns_upstream_visits WHERE profile_id = ?"
    ).bind(profileId).first<{ ts: number | null }>();
    stats.recorded_since = first?.ts ?? null;

    const rangeRows = await db.prepare(`
      SELECT upstream_url AS url, COUNT(*) AS n
      FROM nextdns_upstream_visits
      WHERE profile_id = ? AND timestamp >= ? AND timestamp <= ?
      GROUP BY upstream_url
    `).bind(profileId, since, until).all<{ url: string; n: number }>();

    const monthVisitRows = await db.prepare(`
      SELECT upstream_url AS url, COUNT(*) AS n
      FROM nextdns_upstream_visits
      WHERE profile_id = ? AND timestamp >= ? AND timestamp <= ?
      GROUP BY upstream_url
    `).bind(profileId, bounds.start, bounds.end).all<{ url: string; n: number }>();

    const byUrl = new Map<string, NextDnsUrlStat>();
    const ensure = (url: string) => {
      const existing = byUrl.get(url);
      if (existing) return existing;
      const created: NextDnsUrlStat = {
        upstream_url: url,
        range_visits: 0,
        month_visits: 0,
        limit: NEXTDNS_MONTHLY_QUERY_LIMIT,
        remaining: NEXTDNS_MONTHLY_QUERY_LIMIT
      };
      byUrl.set(url, created);
      return created;
    };

    if (current) ensure(current);
    for (const row of monthVisitRows.results || []) {
      if (!row.url) continue;
      ensure(row.url).month_visits = Number(row.n) || 0;
    }
    for (const row of rangeRows.results || []) {
      if (!row.url) continue;
      ensure(row.url).range_visits = Number(row.n) || 0;
    }

    // The monthly counter started before per-URL visit rows. Use it for the matching URL's month total.
    const counterRows = await db.prepare(`
      SELECT config_fp AS fp, query_count AS n
      FROM nextdns_query_counters
      WHERE profile_id = ? AND month_key = ?
    `).bind(profileId, month).all<{ fp: string; n: number }>();
    for (const row of counterRows.results || []) {
      let matched = false;
      for (const stat of byUrl.values()) {
        const fp = await fingerprintClassifierConfig(stat.upstream_url);
        if (fp !== row.fp) continue;
        stat.month_visits = Math.max(stat.month_visits, Number(row.n) || 0);
        matched = true;
      }
      if (!matched) {
        const unlabeled = ensure("");
        unlabeled.month_visits += Number(row.n) || 0;
      }
    }

    stats.urls = Array.from(byUrl.values())
      .map((stat) => ({
        ...stat,
        remaining: Math.max(0, NEXTDNS_MONTHLY_QUERY_LIMIT - stat.month_visits)
      }))
      .sort((a, b) => b.range_visits - a.range_visits || b.month_visits - a.month_visits || a.upstream_url.localeCompare(b.upstream_url));
  } catch {
    if (current) {
      stats.urls = [{
        upstream_url: current,
        range_visits: 0,
        month_visits: 0,
        limit: NEXTDNS_MONTHLY_QUERY_LIMIT,
        remaining: NEXTDNS_MONTHLY_QUERY_LIMIT
      }];
    }
  }
  return stats;
}
