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
  readFailoverSettings
} from "./settings";
import { flushTelegramOutbox, queueTelegramAlert } from "./telegram";
import { taipeiMonthKey } from "../nextdnsQuota";

function parseSettings(raw: string): ProfileSettings | null {
  try {
    return JSON.parse(raw) as ProfileSettings;
  } catch {
    return null;
  }
}

export async function runNextDnsFailoverJobs(env: Env): Promise<void> {
  const db = env.DB;
  const { results } = await db.prepare("SELECT id, settings FROM profiles").all<{ id: string; settings: string }>();
  const profiles = results || [];
  for (const profile of profiles) {
    try {
      await runProfileFailoverJob(env, profile.id, parseSettings(profile.settings));
    } catch (err) {
      console.error("[NextDNS failover] profile job failed");
      void err;
    }
  }
  try {
    await flushTelegramOutbox(db);
  } catch {
    console.error("[NextDNS failover] telegram flush failed");
  }
}

export async function runProfileFailoverJob(env: Env, profileId: string, settings: ProfileSettings | null): Promise<void> {
  if (!settings) return;
  const failover = readFailoverSettings(settings);
  if (!healthChecksEnabled(failover) || !failover.health) return;

  const model = new NextDnsFailoverModel(env.DB);
  const now = failoverNowSec();
  const owner = `cron:${profileId}:${now}`;
  const endpoints = endpointsForHealth(settings);
  const previousState = await model.getFailoverState(profileId);

  for (const endpoint of endpoints) {
    const interval = endpoint.order === 0 ? failover.health.primary_interval_sec : failover.health.backup_interval_sec;
    const row = await model.getHealth(profileId, endpoint.id);
    const due = !row?.last_check_at || now - row.last_check_at >= interval;
    if (!due) continue;
    const lockKey = `health:${profileId}:${endpoint.id}`;
    const locked = await model.acquireLock(lockKey, owner, now, JOB_LOCK_TTL_SEC);
    if (!locked) continue;
    try {
      const result = await runEndpointHealthCheck({
        db: env.DB,
        profileId,
        endpoint,
        health: failover.health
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
    allowRetest: true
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
  if (!failover.health) return;
  const endpoints = endpointsForHealth(opts.settings).filter((row) => !opts.endpointId || row.id === opts.endpointId);
  for (const endpoint of endpoints) {
    await runEndpointHealthCheck({
      db: opts.env.DB,
      profileId: opts.profileId,
      endpoint,
      health: failover.health
    });
  }
  await selectActiveSource({
    db: opts.env.DB,
    profileId: opts.profileId,
    failover,
    endpoints: endpointsForHealth(opts.settings),
    allowRetest: false
  });
  await pipeline.clearCache(opts.profileId, false, opts.env);
}

export function endpointNeedsCheck(
  lastCheckAt: number | null | undefined,
  intervalSec: number,
  now = failoverNowSec()
): boolean {
  return !lastCheckAt || now - lastCheckAt >= intervalSec;
}
