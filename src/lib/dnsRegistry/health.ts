/**
 * Registry-level health checks: one probe round per DNS entry, shared by
 * every profile that references it. A single round answers both questions
 * at once — connectivity and filtering capability — so there is no separate
 * "ping" check:
 *
 * - The system picks its own test question: an expected-block domain,
 *   auto-picked from learned verdicts and pinned (a manual account-group
 *   domain is only an advanced override). A routine round probes that
 *   one domain — a BLOCK verdict proves connectivity and filtering at
 *   once, so there is no second probe to pay quota for. The expected-
 *   allow domain is probed only at baseline setup, on abnormal results,
 *   on recovery, and on manual checks, to catch "everything blocked".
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
import { referencesForEntry, syncOwnerProfiles } from "./sync";
import { allowProbeNeeded, evaluateFilterProbe } from "../nextdnsFailover/health";
import type { DnsRegistryEntry } from "./core";

export interface RegistryHealthResult {
  entry_id: string;
  status: string;
  reason: string;
  changed: boolean;
  filter_check_source: "manual" | "auto" | null;
  filter_check_block_domain: string | null;
  filter_check_allow_domain: string | null;
  filter_check_last_probed: "block" | "both" | null;
}

interface FilterCheckDomains {
  source: "manual" | "auto";
  blockDomain: string;
  allowDomain: string | null;
  /** Same source/domains as last round and that round ended healthy. */
  baselineEstablished: boolean;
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
  const manualBlock = group?.health_block_domain || null;
  const manualAllow = group?.health_allow_domain || null;
  const pinnedBlock = entry.filter_check_source === "auto"
    ? validLearnedDomain(entry.filter_check_block_domain || "")
    : null;
  const pinnedAllow = entry.filter_check_source === "auto"
    ? validLearnedDomain(entry.filter_check_allow_domain || "")
    : null;

  // Manual override wins for the block domain; the allow side is
  // optional everywhere. A manual allow domain without a manual block
  // domain pairs with the auto-picked block domain — the system still
  // picks the test question, the user only overrode the allow side.
  let source: "manual" | "auto";
  let blockDomain: string | null;
  let allowDomain: string | null;
  if (manualBlock) {
    source = "manual";
    blockDomain = manualBlock;
    allowDomain = manualAllow;
    if (!allowDomain) {
      const picked = await pickAutoFilterDomains(db, entry);
      allowDomain = pinnedAllow || (picked.allowDomain !== blockDomain ? picked.allowDomain : null);
    }
  } else {
    source = "auto";
    const picked = pinnedBlock && (pinnedAllow || manualAllow)
      ? { blockDomain: pinnedBlock, allowDomain: pinnedAllow }
      : await pickAutoFilterDomains(db, entry);
    blockDomain = pinnedBlock || picked.blockDomain;
    if (!blockDomain) return null;
    allowDomain = manualAllow || pinnedAllow
      || (picked.allowDomain !== blockDomain ? picked.allowDomain : null);
  }
  if (allowDomain === blockDomain) allowDomain = null;
  const baselineEstablished =
    entry.filter_check_source === source
    && entry.filter_check_block_domain === blockDomain
    && (entry.filter_check_allow_domain || null) === allowDomain
    && entry.health_status === "healthy";
  return { source, blockDomain, allowDomain, baselineEstablished };
}

export async function runRegistryHealthCheck(opts: {
  db: D1Database;
  entry: DnsRegistryEntry;
  /** Attribute NextDNS probe quota to a referencing profile when known. */
  quotaProfileId?: string;
  /** Manual check: probe the allow domain too, not just the block domain. */
  fullCheck?: boolean;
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
  let lastProbed: "block" | "both" | null = null;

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
      // Routine round: one probe. The block domain's verdict proves
      // connectivity and filtering together; the allow domain is only
      // probed at baseline setup, on abnormal results, on recovery,
      // and on manual checks.
      const deadline = Date.now() + HEALTH_CHECK_DEADLINE_MS;
      const quota = opts.quotaProfileId ? { db: opts.db, profileId: opts.quotaProfileId } : undefined;
      const blockObs = await classifyDomainWithDeadline(entry.url, filterCheck.blockDomain, deadline, quota);
      const allowObs = allowProbeNeeded({
        hasAllowDomain: Boolean(filterCheck.allowDomain),
        fullCheck: opts.fullCheck,
        baselineEstablished: filterCheck.baselineEstablished,
        previousStatus,
        blockVerdict: blockObs.verdict
      })
        ? await classifyDomainWithDeadline(entry.url, filterCheck.allowDomain!, deadline, quota)
        : null;
      lastProbed = allowObs ? "both" : "block";
      const { outcome, reason: probeReason } = evaluateFilterProbe(blockObs, allowObs);
      reason = probeReason;
      if (outcome === "filter_failed") {
        status = "filter_failed";
        failures += 1;
        successes = 0;
      } else if (outcome === "healthy") {
        status = "healthy";
        failures = 0;
        successes += 1;
        lastSuccess = now;
      } else {
        // Unreachable is a connectivity problem, never reported as a
        // filtering failure.
        failures += 1;
        successes = 0;
        if (failures >= HEALTH_TIMEOUT_FAIL_THRESHOLD) status = "unavailable";
      }
    } else {
      // No learned verdicts to auto-pick a test question from yet (and
      // no manual override): this round can only verify connectivity,
      // and says so. Once verdicts accumulate it verifies filtering
      // automatically — the user never has to set anything up.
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
            filter_check_allow_domain: filterCheck?.allowDomain ?? null,
            filter_check_last_probed: lastProbed
          }
        : {})
    });
  }
  if (!entry.builtin && entry.kind === "nextdns" && entry.enabled && filterCheck
    && (entry.filter_check_source !== filterCheck.source
      || entry.filter_check_block_domain !== filterCheck.blockDomain
      || (entry.filter_check_allow_domain || null) !== filterCheck.allowDomain)) {
    await syncOwnerProfiles(opts.db, entry.owner_id).catch(() => []);
  }
  return {
    entry_id: entry.id,
    status,
    reason,
    changed: previousStatus !== status,
    filter_check_source: filterCheck?.source ?? null,
    filter_check_block_domain: filterCheck?.blockDomain ?? null,
    filter_check_allow_domain: filterCheck?.allowDomain ?? null,
    filter_check_last_probed: lastProbed
  };
}
