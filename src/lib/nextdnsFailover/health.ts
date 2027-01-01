import { D1Database } from "@cloudflare/workers-types";
import { fingerprintClassifierConfig } from "../domainDecisions/fingerprint";
import { NextDnsFailoverModel, type EndpointHealthRow } from "../../models/nextdnsFailover";
import { classifyDomainWithDeadline } from "./classify";
import {
  HEALTH_CHECK_DEADLINE_MS,
  HEALTH_TIMEOUT_FAIL_THRESHOLD,
  type NextDnsHealthStatus
} from "./constants";
import { failoverNowMs, failoverNowSec } from "./clock";
import type { NextDnsEndpointConfig, NextDnsHealthConfig } from "./settings";

export interface HealthCheckResult {
  endpoint_id: string;
  status: NextDnsHealthStatus;
  reason: string;
  previous_status: NextDnsHealthStatus | null;
  changed: boolean;
}

function intervalFor(endpoint: NextDnsEndpointConfig, health: NextDnsHealthConfig): number {
  return endpoint.order === 0 ? health.primary_interval_sec : health.backup_interval_sec;
}

export function healthIsFresh(row: EndpointHealthRow | null, endpoint: NextDnsEndpointConfig, health: NextDnsHealthConfig, nowSec = failoverNowSec()): boolean {
  if (!row || row.status !== "healthy" || !row.last_success_at) return false;
  return nowSec - row.last_success_at <= intervalFor(endpoint, health);
}

export function sourceUsableForLearning(row: EndpointHealthRow | null, endpoint: NextDnsEndpointConfig, health: NextDnsHealthConfig | undefined): boolean {
  if (!health) return true;
  if (!row) return false;
  if (row.status === "filter_failed" || row.status === "unavailable" || row.status === "disabled") return false;
  return healthIsFresh(row, endpoint, health);
}

export async function runEndpointHealthCheck(opts: {
  db: D1Database;
  profileId: string;
  endpoint: NextDnsEndpointConfig;
  health: NextDnsHealthConfig;
}): Promise<HealthCheckResult> {
  const model = new NextDnsFailoverModel(opts.db);
  const previous = await model.getHealth(opts.profileId, opts.endpoint.id);
  const fp = await fingerprintClassifierConfig(opts.endpoint.url);
  const now = failoverNowSec();
  const deadline = failoverNowMs() + HEALTH_CHECK_DEADLINE_MS;
  const quota = { db: opts.db, profileId: opts.profileId };

  if (!opts.endpoint.enabled) {
    const row: EndpointHealthRow = {
      profile_id: opts.profileId,
      endpoint_id: opts.endpoint.id,
      classifier_fp: fp,
      status: "disabled",
      last_check_at: now,
      last_success_at: previous?.last_success_at ?? null,
      consecutive_failures: 0,
      consecutive_successes: 0,
      last_reason: "disabled",
      updated_at: now
    };
    await model.upsertHealth(row);
    return {
      endpoint_id: opts.endpoint.id,
      status: "disabled",
      reason: "disabled",
      previous_status: previous?.status ?? null,
      changed: previous?.status !== "disabled"
    };
  }

  const blockObs = await classifyDomainWithDeadline(opts.endpoint.url, opts.health.expected_block_domain, deadline, quota);
  const allowObs = await classifyDomainWithDeadline(opts.endpoint.url, opts.health.expected_allow_domain, deadline, quota);

  let status: NextDnsHealthStatus = previous?.status && previous.status !== "unknown" ? previous.status : "unknown";
  let reason = "ok";
  let failures = previous?.consecutive_failures ?? 0;
  let successes = previous?.consecutive_successes ?? 0;
  let lastSuccess = previous?.last_success_at ?? null;

  const transportFailed =
    (blockObs.verdict === "UNKNOWN" && blockObs.comparison === "unavailable") ||
    (allowObs.verdict === "UNKNOWN" && allowObs.comparison === "unavailable");

  if (blockObs.verdict === "ALLOW") {
    status = "filter_failed";
    reason = "expected_block_allowed";
    failures += 1;
    successes = 0;
  } else if (transportFailed) {
    failures += 1;
    successes = 0;
    reason = "timeout";
    if (failures >= HEALTH_TIMEOUT_FAIL_THRESHOLD) {
      status = "unavailable";
    }
  } else if (blockObs.verdict === "BLOCK" && allowObs.verdict === "ALLOW") {
    status = "healthy";
    reason = "ok";
    failures = 0;
    successes += 1;
    lastSuccess = now;
  } else {
    failures += 1;
    successes = 0;
    reason = "unexpected_health_result";
    if (failures >= HEALTH_TIMEOUT_FAIL_THRESHOLD) {
      status = "unavailable";
    }
  }

  const row: EndpointHealthRow = {
    profile_id: opts.profileId,
    endpoint_id: opts.endpoint.id,
    classifier_fp: fp,
    status,
    last_check_at: now,
    last_success_at: lastSuccess,
    consecutive_failures: failures,
    consecutive_successes: successes,
    last_reason: reason,
    updated_at: now
  };
  await model.upsertHealth(row);
  return {
    endpoint_id: opts.endpoint.id,
    status,
    reason,
    previous_status: previous?.status ?? null,
    changed: (previous?.status ?? "unknown") !== status
  };
}
