import { D1Database } from "@cloudflare/workers-types";
import { normalizeNextDnsUrl, taipeiMonthBounds, taipeiMonthKey } from "../nextdnsQuota";
import { fingerprintClassifierConfig } from "../domainDecisions/fingerprint";
import type { NextDnsEndpointConfig, NextDnsQuotaPolicy } from "./settings";

export interface AccountGroupUsage {
  account_group: string;
  month: string;
  used: number;
  budget: number | null;
  predicted_month_end: number | null;
  observing: boolean;
  endpoints: Array<{ id: string; name: string; month_visits: number }>;
}

function taipeiDayKey(unixSec: number): string {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Taipei",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).format(new Date(unixSec * 1000));
}

function taipeiDayStart(dayKey: string): number {
  return Math.floor(new Date(`${dayKey}T00:00:00+08:00`).getTime() / 1000);
}

export async function readAccountGroupUsage(
  db: D1Database,
  profileId: string,
  endpoints: NextDnsEndpointConfig[],
  policy: NextDnsQuotaPolicy,
  nowSec = Math.floor(Date.now() / 1000)
): Promise<AccountGroupUsage[]> {
  const month = taipeiMonthKey(new Date(nowSec * 1000));
  const bounds = taipeiMonthBounds(new Date(nowSec * 1000));
  const groups = new Map<string, AccountGroupUsage>();

  const ensure = (group: string): AccountGroupUsage => {
    const existing = groups.get(group);
    if (existing) return existing;
    const created: AccountGroupUsage = {
      account_group: group,
      month,
      used: 0,
      budget: policy.monthly_budget ?? null,
      predicted_month_end: null,
      observing: true,
      endpoints: []
    };
    groups.set(group, created);
    return created;
  };

  const urlToEndpoint = new Map<string, NextDnsEndpointConfig>();
  for (const endpoint of endpoints) {
    urlToEndpoint.set(endpoint.url, endpoint);
    ensure(endpoint.account_group).endpoints.push({ id: endpoint.id, name: endpoint.name, month_visits: 0 });
  }

  try {
    const monthRows = await db.prepare(`
      SELECT upstream_url AS url, COUNT(*) AS n
      FROM nextdns_upstream_visits
      WHERE profile_id = ? AND timestamp >= ? AND timestamp <= ?
      GROUP BY upstream_url
    `).bind(profileId, bounds.start, Math.min(bounds.end, nowSec)).all<{ url: string; n: number }>();

    for (const row of monthRows.results || []) {
      const normalized = normalizeNextDnsUrl(row.url);
      const endpoint = urlToEndpoint.get(normalized);
      if (!endpoint) continue;
      const group = ensure(endpoint.account_group);
      group.used += Number(row.n) || 0;
      const detail = group.endpoints.find((item) => item.id === endpoint.id);
      if (detail) detail.month_visits = Number(row.n) || 0;
    }

    const first = await db.prepare(
      "SELECT MIN(timestamp) AS ts FROM nextdns_upstream_visits WHERE profile_id = ?"
    ).bind(profileId).first<{ ts: number | null }>();

    const todayKey = taipeiDayKey(nowSec);
    const todayStart = taipeiDayStart(todayKey);
    const sevenStart = todayStart - 7 * 86400;
    const recordedSince = first?.ts ?? null;
    const observing = !recordedSince || recordedSince > sevenStart;

    const dayRows = observing ? { results: [] as Array<{ url: string; ts: number }> } : await db.prepare(`
      SELECT upstream_url AS url, timestamp AS ts
      FROM nextdns_upstream_visits
      WHERE profile_id = ? AND timestamp >= ? AND timestamp < ?
    `).bind(profileId, sevenStart, todayStart).all<{ url: string; ts: number }>();

    const last7 = new Map<string, number>();
    for (const row of dayRows.results || []) {
      const normalized = normalizeNextDnsUrl(row.url);
      const endpoint = urlToEndpoint.get(normalized);
      if (!endpoint) continue;
      last7.set(endpoint.account_group, (last7.get(endpoint.account_group) || 0) + 1);
    }

    const monthEnd = bounds.end;
    const remainingDays = Math.max(0, Math.ceil((monthEnd - nowSec) / 86400));
    for (const group of groups.values()) {
      group.observing = observing;
      if (!observing) {
        const avg = (last7.get(group.account_group) || 0) / 7;
        group.predicted_month_end = Math.round(group.used + avg * remainingDays);
      }
    }

    // Keep monthly counters as a floor for matching endpoint fingerprints.
    const counterRows = await db.prepare(`
      SELECT config_fp AS fp, query_count AS n
      FROM nextdns_query_counters
      WHERE profile_id = ? AND month_key = ?
    `).bind(profileId, month).all<{ fp: string; n: number }>();
    for (const endpoint of endpoints) {
      const fp = await fingerprintClassifierConfig(endpoint.url);
      const match = (counterRows.results || []).find((row) => row.fp === fp);
      if (!match) continue;
      const group = ensure(endpoint.account_group);
      const detail = group.endpoints.find((item) => item.id === endpoint.id);
      if (detail && Number(match.n) > detail.month_visits) {
        group.used += Number(match.n) - detail.month_visits;
        detail.month_visits = Number(match.n);
      }
    }
  } catch {
    // Stats must not break status reads.
  }

  return Array.from(groups.values()).sort((a, b) => a.account_group.localeCompare(b.account_group));
}

export function groupReachedBudget(usage: AccountGroupUsage, policy: NextDnsQuotaPolicy): boolean {
  if (!policy.monthly_budget) return false;
  return usage.used >= policy.monthly_budget;
}

export function groupReachedAlert(usage: AccountGroupUsage, policy: NextDnsQuotaPolicy): boolean {
  const budget = policy.monthly_budget;
  if (!budget) return false;
  if (usage.used >= Math.floor(budget * policy.alert_threshold)) return true;
  if (!usage.observing && usage.predicted_month_end !== null && usage.predicted_month_end >= budget) return true;
  return false;
}
