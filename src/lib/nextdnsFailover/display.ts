import { ProfileSettings } from "../../types";
import { NextDnsUrlStats } from "../nextdnsQuota";
import { endpointNameForUrl, readFailoverSettings } from "./settings";

export function namespacedNextDnsLabel(settings: ProfileSettings | null | undefined, url: string | null | undefined): string | null {
  if (!url) return null;
  const failover = readFailoverSettings(settings);
  if (!failover.endpoints.length) return url;
  return endpointNameForUrl(settings, url) || "NextDNS";
}

export function applyNextDnsDisplayNames<T extends { nextdns_url?: string | null }>(
  settings: ProfileSettings | null | undefined,
  rows: T[]
): T[] {
  const failover = readFailoverSettings(settings);
  if (!failover.endpoints.length) return rows;
  return rows.map((row) => ({
    ...row,
    nextdns_url: namespacedNextDnsLabel(settings, row.nextdns_url)
  }));
}

export function applyNextDnsUrlStatNames(
  settings: ProfileSettings | null | undefined,
  stats: NextDnsUrlStats
): NextDnsUrlStats & { urls: Array<NextDnsUrlStats["urls"][number] & { source_name?: string }> } {
  const failover = readFailoverSettings(settings);
  if (!failover.endpoints.length) return stats;
  return {
    ...stats,
    urls: stats.urls.map((row) => ({
      ...row,
      source_name: endpointNameForUrl(settings, row.upstream_url) || undefined
    }))
  };
}
