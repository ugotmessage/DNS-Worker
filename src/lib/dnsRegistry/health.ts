/**
 * Registry-level health checks: one probe round per DNS entry, shared by
 * every profile that references it. A single round answers both questions
 * at once — connectivity and filtering capability — so there is no separate
 * "ping" check:
 *
 * - Filtering entries with test domains (manual account-group domains, or
 *   auto domains pinned from learned verdicts) probe one expected-block
 *   and one expected-allow domain. Getting verdicts back proves the entry
 *   is reachable; the verdicts themselves prove filtering still works.
 * - Only when no test domains exist at all (nothing manual, no learned
 *   verdicts yet) does the round fall back to a plain resolution probe,
 *   which verifies connectivity only and says so.
 * - General DNS entries always get the plain resolution probe.
 *
 * Probes never write learned verdicts: a health result must not teach the
 * profile a new verdict or learn a filtering failure back in.
 */
import { D1Database } from "@cloudflare/workers-types";
import { DnsRegistryModel, type DnsRegistryGroup } from "../../models/dnsRegistry";
import { classifyDomainWithDeadline } from "../nextdnsFailover/classify";
import { HEALTH_CHECK_DEADLINE_MS, HEALTH_TIMEOUT_FAIL_THRESHOLD } from "../nextdnsFailover/constants";
import { probeDnsEndpoint } from "../domainDecisions/probe";
import { fingerprintClassifierConfig } from "../domainDecisions/fingerprint";
import { normalizeDecisionHostname } from "../domainDecisions/normalize";
import { referencesForEntry } from "./sync";
import type { DnsRegistryEntry } from "./core";

export interface RegistryHealthResult {
  entry_id: string;
  status: string;
  reason: string;
  changed: boolean;
  filter_check_source: "manual" | "auto" | null;
  filter_check_block_domain: string | null;
  filter_check_allow_domain: string | null;
}

interface FilterCheckDomains {
  source: "manual" | "auto";
  blockDomain: string;
  allowDomain: string | null;
}

function validLearnedDomain(domain: string): string | null {
  const normalized = normalizeDecisionHostname(domain);
  if ("error" in normalized || normalized.discardedPath) return null;
  // Learned rows store bare hostnames; anything that normalizes to a
  // different value is malformed data, not a test domain.
  return normalized.hostname === domain ? domain : null;
}

/**
 * Pick auto test domains from learned verdicts of profiles referencing this
 * entry. The most recent BLOCK and ALLOW verdicts for this entry's
 * classifier fingerprint win, excluding domains the user manually
 * overrode. Once picked, the pair is pinned on the entry (see
 * runRegistryHealthCheck) so later rounds keep probing the same domains:
 * if filtering stops blocking the pinned domain, the check reports the
 * failure instead of hopping to a domain that still blocks.
 */
async function pickAutoFilterDomains(
  db: D1Database,
  entry: DnsRegistryEntry
): Promise<{ blockDomain: string | null; allowDomain: string | null }> {
  const references = await referencesForEntry(db, entry.owner_id, entry.id, entry.url).catch(() => []);
  const profileIds = [...new Set(
    references
      .filter((r) => r.roles.includes("teacher") || r.roles.includes("legacy"))
      .map((r) => r.profile_id)
  )];
  if (!profileIds.length) return { blockDomain: null, allowDomain: null };
  const fp = await fingerprintClassifierConfig(entry.url);
  const placeholders = profileIds.map(() => "?").join(", ");
  const { results } = await db
    .prepare(
      `SELECT domain, verdict, learned_at FROM domain_learned_verdicts
        WHERE classifier_fp = ? AND profile_id IN (${placeholders})
          AND NOT EXISTS (
            SELECT 1 FROM domain_manual_overrides o
             WHERE o.profile_id = domain_learned_verdicts.profile_id
               AND o.domain = domain_learned_verdicts.domain
          )
        ORDER BY learned_at DESC, domain ASC
        LIMIT 200`
    )
    .bind(fp, ...profileIds)
    .all<{ domain: string; verdict: string; learned_at: number }>()
    .catch(() => ({ results: [] as Array<{ domain: string; verdict: string; learned_at: number }> }));
  let blockDomain: string | null = null;
  let allowDomain: string | null = null;
  for (const row of results || []) {
    const domain = validLearnedDomain(row.domain);
    if (!domain) continue;
    if (row.verdict === "BLOCK" && !blockDomain && domain !== allowDomain) blockDomain = domain;
    if (row.verdict === "ALLOW" && !allowDomain && domain !== blockDomain) allowDomain = domain;
    if (blockDomain && allowDomain) break;
  }
  return { blockDomain, allowDomain };
}

async function resolveFilterCheckDomains(
  db: D1Database,
  entry: DnsRegistryEntry,
  group: DnsRegistryGroup | undefined
): Promise<FilterCheckDomains | null> {
  // Manual account-group domains always win over auto-picked ones.
  if (group?.health_block_domain && group?.health_allow_domain) {
    return {
      source: "manual",
      blockDomain: group.health_block_domain,
      allowDomain: group.health_allow_domain
    };
  }
  // Pinned auto domains stay pinned; only fill a missing allow side once
  // an ALLOW verdict has been learned.
  const pinnedBlock = entry.filter_check_source === "auto"
    ? validLearnedDomain(entry.filter_check_block_domain || "")
    : null;
  const pinnedAllow = entry.filter_check_source === "auto"
    ? validLearnedDomain(entry.filter_check_allow_domain || "")
    : null;
  if (pinnedBlock && pinnedAllow) {
    return { source: "auto", blockDomain: pinnedBlock, allowDomain: pinnedAllow };
  }
  const picked = await pickAutoFilterDomains(db, entry);
  const blockDomain = pinnedBlock || picked.blockDomain;
  if (!blockDomain) return null;
  const allowDomain = pinnedAllow || (picked.allowDomain !== blockDomain ? picked.allowDomain : null);
  return { source: "auto", blockDomain, allowDomain };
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
  let filterCheck: FilterCheckDomains | null = null;

  if (!entry.enabled) {
    status = "disabled";
    reason = "disabled";
    failures = 0;
    successes = 0;
  } else if (entry.kind === "nextdns") {
    const groups = await model.listGroups(entry.owner_id);
    const group = groups.find((g) => g.account_group === entry.account_group);
    filterCheck = await resolveFilterCheckDomains(opts.db, entry, group);
    if (filterCheck) {
      // One probe round for both facts: verdicts coming back prove
      // connectivity, and the verdicts prove filtering. No separate
      // example.com connectivity probe on top.
      const deadline = Date.now() + HEALTH_CHECK_DEADLINE_MS;
      const quota = opts.quotaProfileId ? { db: opts.db, profileId: opts.quotaProfileId } : undefined;
      const blockObs = await classifyDomainWithDeadline(entry.url, filterCheck.blockDomain, deadline, quota);
      const allowObs = filterCheck.allowDomain
        ? await classifyDomainWithDeadline(entry.url, filterCheck.allowDomain, deadline, quota)
        : null;
      const transportFailed =
        (blockObs.verdict === "UNKNOWN" && blockObs.comparison === "unavailable") ||
        (allowObs?.verdict === "UNKNOWN" && allowObs.comparison === "unavailable");
      if (blockObs.verdict === "ALLOW") {
        status = "filter_failed";
        reason = "expected_block_allowed";
        failures += 1;
        successes = 0;
      } else if (transportFailed) {
        // Unreachable is a connectivity problem, never reported as a
        // filtering failure.
        failures += 1;
        successes = 0;
        reason = "timeout";
        if (failures >= HEALTH_TIMEOUT_FAIL_THRESHOLD) status = "unavailable";
      } else if (blockObs.verdict === "BLOCK" && (!allowObs || allowObs.verdict === "ALLOW")) {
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
      // No manual test domains and no learned verdicts to auto-pick from
      // yet: this round can only verify connectivity, and says so.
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
      last_reason: reason,
      // Persist which domains this round used (pinning auto picks). When
      // no domains were available, clear any stale source so the UI does
      // not claim a verification that did not happen.
      ...(entry.kind === "nextdns" && entry.enabled
        ? {
            filter_check_source: filterCheck?.source ?? null,
            filter_check_block_domain: filterCheck?.blockDomain ?? null,
            filter_check_allow_domain: filterCheck?.allowDomain ?? null
          }
        : {})
    });
  }
  return {
    entry_id: entry.id,
    status,
    reason,
    changed: previousStatus !== status,
    filter_check_source: filterCheck?.source ?? null,
    filter_check_block_domain: filterCheck?.blockDomain ?? null,
    filter_check_allow_domain: filterCheck?.allowDomain ?? null
  };
}
