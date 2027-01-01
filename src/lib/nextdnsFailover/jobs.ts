import { Env, ProfileSettings } from "../../types";
import { pipeline } from "../../pipeline";
import { NextDnsFailoverModel } from "../../models/nextdnsFailover";
import { JOB_LOCK_TTL_SEC } from "./constants";
import { failoverNowSec } from "./clock";
import { runEndpointHealthCheck } from "./health";
import { groupReachedAlert, groupReachedBudget, readAccountGroupUsage } from "./quota";
import { selectActiveSource } from "./selector";
import {
  endpointsForHealth,
  healthChecksEnabled,
  readFailoverSettings,
  resolvedEndpoints
} from "./settings";
import { flushTelegramOutbox, queueTelegramAlert } from "./telegram";
import { taipeiMonthKey } from "../nextdnsQuota";
import { DnsRegistryModel } from "../../models/dnsRegistry";
import { effectiveCheckIntervalSec, type DnsRegistryEntry } from "../dnsRegistry/core";
import { runRegistryHealthCheck } from "../dnsRegistry/health";
import { referencesForEntry } from "../dnsRegistry/sync";
import { fingerprintClassifierConfig } from "../domainDecisions/fingerprint";

function parseSettings(raw: string): ProfileSettings | null {
  try {
    return JSON.parse(raw) as ProfileSettings;
  } catch {
    return null;
  }
}

export async function runNextDnsFailoverJobs(env: Env): Promise<void> {
  const db = env.DB;
  const { results } = await db.prepare("SELECT id, owner_id, settings FROM profiles").all<{ id: string; owner_id: string; settings: string }>();
  const profiles = results || [];
  for (const profile of profiles) {
    try {
      await runProfileFailoverJob(env, profile.id, parseSettings(profile.settings), profile.owner_id);
    } catch (err) {
      console.error("[NextDNS failover] profile job failed");
      void err;
    }
  }
  try {
    await runRegistryHealthJobs(env);
  } catch (err) {
    console.error("[DNS registry] health jobs failed");
    void err;
  }
  try {
    await flushTelegramOutbox(db);
  } catch {
    console.error("[NextDNS failover] telegram flush failed");
  }
}

/**
 * Interval governing one profile failover health check: the entry's explicit
 * per-entry choice when set (0 disables periodic checks), else the legacy
 * primary (order 0) / backup group interval.
 */
export function profileEndpointIntervalSec(
  order: number,
  health: { primary_interval_sec: number; backup_interval_sec: number },
  registryEntry: Pick<DnsRegistryEntry, "check_interval_sec"> | null | undefined
): number {
  if (registryEntry && registryEntry.check_interval_sec !== null && registryEntry.check_interval_sec !== undefined) {
    return registryEntry.check_interval_sec;
  }
  return order === 0 ? health.primary_interval_sec : health.backup_interval_sec;
}


/**
 * Check one endpoint for a profile. Registry entries are probed once per
 * DNS with the account's one shared system-picked test question
 * (manual override wins),
 * and the result is mirrored into the profile health row the selector
 * reads — so failover switching works with auto domains and never needs
 * manual test domains. Non-registry (legacy) endpoints use the shared
 * materialized health domains.
 */
async function checkEndpointForProfile(opts: {
  env: Env;
  profileId: string;
  ownerId?: string;
  endpoint: { id: string; name: string; url: string; enabled: boolean; order: number; account_group: string };
  health: { expected_block_domain: string; expected_allow_domain?: string; primary_interval_sec: number; backup_interval_sec: number };
  intervalSec: number;
  fullCheck?: boolean;
  force?: boolean;
}): Promise<{ status: string; changed: boolean }> {
  const model = new NextDnsFailoverModel(opts.env.DB);
  const previous = await model.getHealth(opts.profileId, opts.endpoint.id);
  const registryEntry = opts.ownerId
    ? await new DnsRegistryModel(opts.env.DB).getById(opts.ownerId, opts.endpoint.id).catch(() => null)
    : null;
  if (registryEntry && opts.ownerId) {
    const now = failoverNowSec();
    const fresh = registryEntry.last_check_at
      && now - registryEntry.last_check_at < opts.intervalSec;
    if (!fresh || opts.fullCheck || opts.force) {
      await runRegistryHealthCheck({
        db: opts.env.DB,
        entry: registryEntry,
        quotaProfileId: opts.profileId,
        fullCheck: opts.fullCheck
      }).catch(() => null);
    }
    const freshEntry = await new DnsRegistryModel(opts.env.DB)
      .getById(opts.ownerId, opts.endpoint.id).catch(() => registryEntry);
    const entry = freshEntry || registryEntry;
    const status = (["healthy", "filter_failed", "unavailable", "disabled"].includes(entry.health_status)
      ? entry.health_status
      : "unknown") as never;
    await model.upsertHealth({
      profile_id: opts.profileId,
      endpoint_id: opts.endpoint.id,
      classifier_fp: await fingerprintClassifierConfig(opts.endpoint.url),
      status,
      last_check_at: entry.last_check_at,
      last_success_at: entry.last_success_at,
      consecutive_failures: entry.consecutive_failures,
      consecutive_successes: entry.consecutive_successes,
      last_reason: entry.last_reason,
      updated_at: now
    });
    return { status: entry.health_status, changed: (previous?.status ?? "unknown") !== entry.health_status };
  }
  if (!opts.health.expected_block_domain) {
    return { status: previous?.status ?? "unknown", changed: false };
  }
  const result = await runEndpointHealthCheck({
    db: opts.env.DB,
    profileId: opts.profileId,
    endpoint: opts.endpoint,
    health: opts.health,
    fullCheck: opts.fullCheck
  });
  return { status: result.status, changed: result.changed };
}

export async function runProfileFailoverJob(env: Env, profileId: string, settings: ProfileSettings | null, ownerId?: string): Promise<void> {
  if (!settings) return;
  const failover = readFailoverSettings(settings);
  if (!healthChecksEnabled(failover) || !failover.health) return;

  const model = new NextDnsFailoverModel(env.DB);
  const now = failoverNowSec();
  const owner = `cron:${profileId}:${now}`;
  const endpoints = endpointsForHealth(settings);
  const previousState = await model.getFailoverState(profileId);

  for (const endpoint of endpoints) {
    // A per-entry interval chosen in DNS Management governs this profile
    // check too (0 = no periodic check); otherwise the legacy group
    // primary/backup interval from the materialized health config applies.
    const registryEntry = ownerId
      ? await new DnsRegistryModel(env.DB).getById(ownerId, endpoint.id).catch(() => null)
      : null;
    const interval = profileEndpointIntervalSec(endpoint.order, failover.health, registryEntry);
    if (interval === 0) continue;
    const row = await model.getHealth(profileId, endpoint.id);
    const due = !row?.last_check_at || now - row.last_check_at >= interval;
    if (!due) continue;
    const lockKey = `health:${profileId}:${endpoint.id}`;
    const locked = await model.acquireLock(lockKey, owner, now, JOB_LOCK_TTL_SEC);
    if (!locked) continue;
    try {
      const result = await checkEndpointForProfile({
        env,
        profileId,
        ownerId,
        endpoint,
        health: failover.health,
        intervalSec: interval
      });
      if (result.changed) {
        await queueTelegramAlert({
          db: env.DB,
          profileId,
          dedupKey: `health:${endpoint.id}:${result.status}`,
          message: `NextDNS source ${endpoint.name} is now ${result.status}.`
        });
      }
    } finally {
      await model.releaseLock(lockKey, owner);
    }
  }

  const selected = await selectActiveSource({
    db: env.DB,
    profileId,
    failover,
    endpoints,
    allowRetest: true,
    retestEndpoint: async (endpoint) => {
      await checkEndpointForProfile({
        env,
        profileId,
        ownerId,
        endpoint,
        health: failover.health!,
        intervalSec: profileEndpointIntervalSec(endpoint.order, failover.health!, null),
        force: true
      });
    }
  });
  if (selected.switched) {
    await pipeline.clearCache(profileId, false, env);
    const fromName = endpoints.find((row) => row.id === previousState?.active_endpoint_id)?.name || "primary";
    const toName = selected.endpoint?.name || "none";
    await queueTelegramAlert({
      db: env.DB,
      profileId,
      dedupKey: `failover:${previousState?.active_endpoint_id || "none"}:${selected.endpoint?.id || "none"}:${selected.reason}`,
      message: `NextDNS source switched from ${fromName} to ${toName}.`
    });
  }
  if (selected.allUnavailable) {
    await queueTelegramAlert({
      db: env.DB,
      profileId,
      dedupKey: `all_unavailable:${now - (now % 3600)}`,
      message: "All NextDNS sources are unavailable."
    });
  }

  const usage = await readAccountGroupUsage(env.DB, profileId, endpoints, failover.quota);
  const month = taipeiMonthKey();
  for (const group of usage) {
    if (groupReachedAlert(group, failover.quota)) {
      await queueTelegramAlert({
        db: env.DB,
        profileId,
        dedupKey: `quota:${group.account_group}:${month}:${failover.quota.alert_threshold}`,
        message: `NextDNS account group ${group.account_group} used ${group.used} queries this month.`
      });
    }
    if (failover.quota.auto_failover_on_threshold && groupReachedBudget(group, failover.quota)) {
      await queueTelegramAlert({
        db: env.DB,
        profileId,
        dedupKey: `quota-failover:${group.account_group}:${month}`,
        message: `NextDNS account group ${group.account_group} reached its configured budget.`
      });
    }
  }
}

export async function runImmediateHealthChecks(opts: {
  env: Env;
  profileId: string;
  settings: ProfileSettings;
  endpointId?: string;
}): Promise<void> {
  const failover = readFailoverSettings(opts.settings);
  const endpoints = resolvedEndpoints(opts.settings)
    .filter((row) => !opts.endpointId || row.id === opts.endpointId);
  if (!endpoints.length) return;
  const profileRow = await opts.env.DB
    .prepare("SELECT owner_id FROM profiles WHERE id = ?")
    .bind(opts.profileId)
    .first<{ owner_id: string }>()
    .catch(() => null);
  const health = failover.health || {
    expected_block_domain: "",
    primary_interval_sec: 900,
    backup_interval_sec: 3600
  };
  for (const endpoint of endpoints) {
    if (profileRow?.owner_id || failover.health) {
      await checkEndpointForProfile({
        env: opts.env,
        profileId: opts.profileId,
        ownerId: profileRow?.owner_id,
        endpoint,
        health,
        intervalSec: 0,
        fullCheck: true,
        force: true
      }).catch(() => null);
    }
  }
  if (failover.health) {
    await selectActiveSource({
      db: opts.env.DB,
      profileId: opts.profileId,
      failover,
      endpoints: endpointsForHealth(opts.settings),
      allowRetest: false
    });
  }
  await pipeline.clearCache(opts.profileId, false, opts.env);
}

export function endpointNeedsCheck(
  lastCheckAt: number | null | undefined,
  intervalSec: number,
  now = failoverNowSec()
): boolean {
  return !lastCheckAt || now - lastCheckAt >= intervalSec;
}

/**
 * Periodic health checks for registry entries not covered by a profile
 * failover job (general DNS, unreferenced entries). Filtering entries are
 * normally probed through their profiles and mirrored back; this pass
 * only fills gaps so each entry is still probed once per interval. The
 * interval is the entry's effective interval (see effectiveCheckIntervalSec),
 * the same value DNS Management displays.
 */
export async function runRegistryHealthJobs(env: Env): Promise<void> {
  const db = env.DB;
  const { results } = await db
    .prepare("SELECT * FROM dns_registry WHERE enabled = 1")
    .all<Record<string, unknown>>()
    .catch(() => ({ results: [] as Record<string, unknown>[] }));
  const model = new DnsRegistryModel(db);
  const now = failoverNowSec();
  for (const raw of results || []) {
    const entry = {
      id: String(raw.id),
      owner_id: String(raw.owner_id),
      name: String(raw.name),
      url: String(raw.url),
      normalized_url: String(raw.normalized_url),
      kind: String(raw.kind) as never,
      account_group: String(raw.account_group || "default"),
      enabled: Number(raw.enabled) !== 0,
      health_status: String(raw.health_status || "unknown"),
      last_check_at: raw.last_check_at == null ? null : Number(raw.last_check_at),
      last_success_at: raw.last_success_at == null ? null : Number(raw.last_success_at),
      consecutive_failures: Number(raw.consecutive_failures || 0),
      consecutive_successes: Number(raw.consecutive_successes || 0),
      last_reason: (raw.last_reason as string) || null,
      check_interval_sec: raw.check_interval_sec == null ? null : Number(raw.check_interval_sec),
      filter_check_source: raw.filter_check_source === "manual" || raw.filter_check_source === "auto"
        ? (raw.filter_check_source as "manual" | "auto")
        : null,
      filter_check_block_domain: (raw.filter_check_block_domain as string) || null,
      filter_check_allow_domain: (raw.filter_check_allow_domain as string) || null,
      filter_check_last_probed: raw.filter_check_last_probed === "block" || raw.filter_check_last_probed === "both"
        ? (raw.filter_check_last_probed as "block" | "both")
        : null,
      created_at: Number(raw.created_at || 0),
      updated_at: Number(raw.updated_at || 0)
    };
    const groups = await model.listGroups(entry.owner_id).catch(() => []);
    const group = groups.find((g) => g.account_group === entry.account_group);
    const references = await referencesForEntry(db, entry.owner_id, entry.id, entry.url).catch(() => []);
    // Same effective interval the UI displays: explicit per-entry choice
    // (0 = never probe periodically), else legacy group primary/backup
    // (primary when some profile references it first) / hourly general DNS.
    const interval = effectiveCheckIntervalSec(
      entry,
      group,
      references.some((r) => r.teacher_order === 0)
    );
    if (!interval) continue;
    if (entry.last_check_at && now - entry.last_check_at < interval) continue;
    await runRegistryHealthCheck({
      db,
      entry,
      quotaProfileId: references[0]?.profile_id
    }).catch(() => null);
  }
}
