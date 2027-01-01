/**
 * Registry-level health checks: one probe per DNS entry, shared by every
 * profile that references it. NextDNS entries with configured filtering
 * test domains verify filtering (block domain must block, allow domain
 * must resolve); everything else gets a plain resolution probe.
 */
import { D1Database } from "@cloudflare/workers-types";
import { DnsRegistryModel } from "../../models/dnsRegistry";
import { classifyDomainWithDeadline } from "../nextdnsFailover/classify";
import { HEALTH_CHECK_DEADLINE_MS, HEALTH_TIMEOUT_FAIL_THRESHOLD } from "../nextdnsFailover/constants";
import { probeDnsEndpoint } from "../domainDecisions/probe";
import type { DnsRegistryEntry } from "./core";

export interface RegistryHealthResult {
  entry_id: string;
  status: string;
  reason: string;
  changed: boolean;
}

export async function runRegistryHealthCheck(opts: {
  db: D1Database;
  entry: DnsRegistryEntry;
  /** Attribute NextDNS probe quota to a referencing profile when known. */
  quotaProfileId?: string;
}): Promise<RegistryHealthResult> {
  const model = new DnsRegistryModel(opts.db);
  const entry = opts.entry;
  const now = Math.floor(Date.now() / 1000);
  const previousStatus = entry.health_status || "unknown";
  let status = previousStatus;
  let reason = "ok";
  let failures = entry.consecutive_failures || 0;
  let successes = entry.consecutive_successes || 0;
  let lastSuccess = entry.last_success_at;

  if (!entry.enabled) {
    status = "disabled";
    reason = "disabled";
    failures = 0;
    successes = 0;
  } else if (entry.kind === "nextdns") {
    const groups = await model.listGroups(entry.owner_id);
    const group = groups.find((g) => g.account_group === entry.account_group);
    if (group?.health_block_domain && group?.health_allow_domain) {
      const deadline = Date.now() + HEALTH_CHECK_DEADLINE_MS;
      const quota = opts.quotaProfileId ? { db: opts.db, profileId: opts.quotaProfileId } : undefined;
      const blockObs = await classifyDomainWithDeadline(entry.url, group.health_block_domain, deadline, quota);
      const allowObs = await classifyDomainWithDeadline(entry.url, group.health_allow_domain, deadline, quota);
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
        if (failures >= HEALTH_TIMEOUT_FAIL_THRESHOLD) status = "unavailable";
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
        if (failures >= HEALTH_TIMEOUT_FAIL_THRESHOLD) status = "unavailable";
      }
    } else {
      // No filtering test domains configured yet: resolution-only probe.
      // Status stays honest: reachable, filtering unverified.
      const obs = await probeDnsEndpoint(entry.url, "example.com", "A",
        opts.quotaProfileId ? { db: opts.db, profileId: opts.quotaProfileId } : undefined);
      if (obs.ok) {
        status = "reachable";
        reason = "filtering_unverified";
        failures = 0;
        successes += 1;
        lastSuccess = now;
      } else {
        failures += 1;
        successes = 0;
        reason = "timeout";
        if (failures >= HEALTH_TIMEOUT_FAIL_THRESHOLD) status = "unavailable";
      }
    }
  } else {
    const obs = await probeDnsEndpoint(entry.url, "example.com", "A");
    if (obs.ok && (obs.rcode === 0 || obs.rcode === 3)) {
      status = "healthy";
      reason = "ok";
      failures = 0;
      successes += 1;
      lastSuccess = now;
    } else {
      failures += 1;
      successes = 0;
      reason = obs.ok ? `rcode_${obs.rcode}` : "timeout";
      if (failures >= HEALTH_TIMEOUT_FAIL_THRESHOLD) status = "unavailable";
      else if (previousStatus === "unknown") status = "unknown";
    }
  }

  if (!entry.builtin) {
    await model.recordHealth(entry.owner_id, entry.id, {
      status,
      last_check_at: now,
      last_success_at: lastSuccess,
      consecutive_failures: failures,
      consecutive_successes: successes,
      last_reason: reason
    });
  }
  return { entry_id: entry.id, status, reason, changed: previousStatus !== status };
}
