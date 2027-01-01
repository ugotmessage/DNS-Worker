import { D1Database } from "@cloudflare/workers-types";
import { NextDnsFailoverModel, type EndpointHealthRow } from "../../models/nextdnsFailover";
import { PRIMARY_RECOVERY_SUCCESS_THRESHOLD } from "./constants";
import { failoverNowSec } from "./clock";
import { healthIsFresh, runEndpointHealthCheck, sourceUsableForLearning } from "./health";
import { groupReachedBudget, readAccountGroupUsage } from "./quota";
import {
  healthChecksEnabled,
  orderedEnabledEndpoints,
  type NextDnsEndpointConfig,
  type NextDnsFailoverSettings
} from "./settings";

export interface SelectedSource {
  endpoint: NextDnsEndpointConfig | null;
  switched: boolean;
  reason: string;
  allUnavailable: boolean;
}

function healthMap(rows: EndpointHealthRow[]): Map<string, EndpointHealthRow> {
  return new Map(rows.map((row) => [row.endpoint_id, row]));
}

function endpointHealthy(
  endpoint: NextDnsEndpointConfig,
  healthRows: Map<string, EndpointHealthRow>,
  failover: NextDnsFailoverSettings
): boolean {
  if (!healthChecksEnabled(failover) || !failover.health) return true;
  const row = healthRows.get(endpoint.id) || null;
  if (!row) return false;
  if (row.status === "filter_failed" || row.status === "unavailable" || row.status === "disabled") return false;
  return healthIsFresh(row, endpoint, failover.health);
}

export async function selectActiveSource(opts: {
  db: D1Database;
  profileId: string;
  failover: NextDnsFailoverSettings;
  endpoints?: NextDnsEndpointConfig[];
  allowRetest?: boolean;
  /** Custom retest (registry entries probe with their own auto-picked
   * test domain instead of the shared materialized health domains). */
  retestEndpoint?: (endpoint: NextDnsEndpointConfig) => Promise<void>;
}): Promise<SelectedSource> {
  const endpoints = (opts.endpoints && opts.endpoints.length)
    ? opts.endpoints.filter((row) => row.enabled)
    : orderedEnabledEndpoints(opts.failover);
  if (!endpoints.length) {
    return { endpoint: null, switched: false, reason: "no_endpoints", allUnavailable: true };
  }
  if (!healthChecksEnabled(opts.failover)) {
    return { endpoint: endpoints[0], switched: false, reason: "legacy", allUnavailable: false };
  }

  const model = new NextDnsFailoverModel(opts.db);
  const rows = healthMap(await model.listHealth(opts.profileId));
  const state = await model.getFailoverState(opts.profileId);
  const primary = endpoints[0];
  const now = failoverNowSec();

  const maybeRetest = async (endpoint: NextDnsEndpointConfig) => {
    if (!opts.allowRetest || !opts.failover.health) return;
    const row = rows.get(endpoint.id) || null;
    if (healthIsFresh(row, endpoint, opts.failover.health)) return;
    if (opts.retestEndpoint) {
      await opts.retestEndpoint(endpoint);
    } else {
      await runEndpointHealthCheck({
        db: opts.db,
        profileId: opts.profileId,
        endpoint,
        health: opts.failover.health
      });
    }
    const updated = await model.getHealth(opts.profileId, endpoint.id);
    if (updated) rows.set(endpoint.id, updated);
  };

  let quotaForced: NextDnsEndpointConfig | null = null;
  if (opts.failover.quota.auto_failover_on_threshold && opts.failover.quota.monthly_budget) {
    const usage = await readAccountGroupUsage(opts.db, opts.profileId, endpoints, opts.failover.quota);
    const primaryUsage = usage.find((row) => row.account_group === primary.account_group);
    if (primaryUsage && groupReachedBudget(primaryUsage, opts.failover.quota)) {
      const designated = endpoints.find((row) => row.id === opts.failover.quota.designated_backup_id) || null;
      if (designated) {
        await maybeRetest(designated);
        if (endpointHealthy(designated, rows, opts.failover)) {
          quotaForced = designated;
        }
      }
    }
  }

  const currentId = quotaForced?.id || state?.active_endpoint_id || primary.id;
  let current = quotaForced || endpoints.find((row) => row.id === currentId) || primary;

  if (!quotaForced) {
    await maybeRetest(current);
    if (!endpointHealthy(current, rows, opts.failover)) {
      const fallback = [];
      for (const endpoint of endpoints) {
        if (endpoint.id === current.id) continue;
        await maybeRetest(endpoint);
        if (endpointHealthy(endpoint, rows, opts.failover)) fallback.push(endpoint);
      }
      if (fallback.length) {
        current = fallback[0];
      } else {
        await persistState(model, opts.profileId, current.id, state?.active_endpoint_id || null, 0, "all_unavailable", now);
        return { endpoint: null, switched: (state?.active_endpoint_id || primary.id) !== current.id, reason: "all_unavailable", allUnavailable: true };
      }
    } else if (current.id !== primary.id) {
      await maybeRetest(primary);
      const primaryRow = rows.get(primary.id) || null;
      const recovered = endpointHealthy(primary, rows, opts.failover)
        && (primaryRow?.consecutive_successes || 0) >= PRIMARY_RECOVERY_SUCCESS_THRESHOLD;
      if (recovered) {
        current = primary;
      }
    }
  }

  const previous = state?.active_endpoint_id || primary.id;
  const switched = previous !== current.id;
  await persistState(
    model,
    opts.profileId,
    current.id,
    switched ? previous : state?.previous_endpoint_id || null,
    current.id === primary.id ? 0 : (rows.get(primary.id)?.consecutive_successes || 0),
    quotaForced ? "quota_threshold" : switched ? "health_failover" : "steady",
    now
  );
  return {
    endpoint: current,
    switched,
    reason: quotaForced ? "quota_threshold" : switched ? "health_failover" : "steady",
    allUnavailable: false
  };
}

async function persistState(
  model: NextDnsFailoverModel,
  profileId: string,
  active: string | null,
  previous: string | null,
  recovery: number,
  reason: string,
  now: number
): Promise<void> {
  const existing = await model.getFailoverState(profileId);
  await model.upsertFailoverState({
    profile_id: profileId,
    active_endpoint_id: active,
    previous_endpoint_id: previous,
    switched_at: existing?.active_endpoint_id !== active ? now : existing?.switched_at ?? now,
    recovery_successes: recovery,
    last_reason: reason,
    updated_at: now
  });
}

export async function sourceMayLearnAllow(
  db: D1Database,
  profileId: string,
  endpoint: NextDnsEndpointConfig,
  failover: NextDnsFailoverSettings
): Promise<boolean> {
  if (!healthChecksEnabled(failover) || !failover.health) return true;
  const row = await new NextDnsFailoverModel(db).getHealth(profileId, endpoint.id);
  return sourceUsableForLearning(row, endpoint, failover.health);
}
