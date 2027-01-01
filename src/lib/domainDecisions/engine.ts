import { D1Database } from "@cloudflare/workers-types";
import { Context, ProfileSettings, Rule } from "../../types";
import { DNSFilter } from "../filtering";
import { DomainDecisionModel, StoredVerdict } from "../../models/domainDecision";
import { ClassificationResult } from "./classify";
import { fingerprintClassifierConfig } from "./fingerprint";
import { normalizeDecisionHostname } from "./normalize";
import { readDomainDecisionSettings } from "./settings";
import {
  classifyDomain,
  classifyDomainWithDeadline,
  resetDomainDecisionInflightForTests
} from "../nextdnsFailover/classify";
import { CLASSIFY_FAILOVER_DEADLINE_MS } from "../nextdnsFailover/constants";
import { failoverNowMs } from "../nextdnsFailover/clock";
import { selectActiveSource, sourceMayLearnAllow } from "../nextdnsFailover/selector";
import {
  healthChecksEnabled,
  multiEndpointFailoverEnabled,
  readFailoverSettings,
  resolvedEndpoints,
  type NextDnsEndpointConfig
} from "../nextdnsFailover/settings";
import { pipelineCache } from "../../pipeline/cache";

export { resetDomainDecisionInflightForTests };
export type { ClassificationResult };

export type ResolutionPath =
  | "feature_disabled"
  | "custom_rule"
  | "manual_override"
  | "learned_block"
  | "learned_allow"
  | "classifier_block"
  | "classifier_allow"
  | "unknown_policy"
  | "unavailable";

export interface DomainDecisionPreview {
  hostname: string;
  discarded_path: boolean;
  feature_enabled: boolean;
  learning_enabled: boolean;
  classifier_configured: boolean;
  observed: ClassificationResult | null;
  observed_status: "available" | "unavailable" | "skipped";
  learned_verdict: StoredVerdict | null;
  manual_override: StoredVerdict | null;
  custom_rule: { type: Rule["type"]; pattern: string } | null;
  custom_rule_conflict: boolean;
  effective_action: "BLOCK" | "ALLOW" | "REDIRECT" | "FAIL" | "UNCHANGED";
  resolution_path: ResolutionPath;
  unknown_policy: "BLOCK" | "FAIL" | "DEFAULT";
}

export interface LiveDecision {
  action: "BLOCK" | "ALLOW" | "FAIL";
  path: ResolutionPath;
  persistLearned?: StoredVerdict;
}

/**
 * Action when DNS filtering has no answer. DEFAULT follows the profile's
 * "on no match" default policy: allow-all resolves via the allow
 * resolvers, block-all blocks locally. This never writes a learned
 * verdict, so the next query asks DNS filtering again.
 */
function unknownAction(
  feature: ReturnType<typeof readDomainDecisionSettings>,
  settings: ProfileSettings
): "BLOCK" | "ALLOW" | "FAIL" {
  if (feature.unknown_policy === "FAIL") return "FAIL";
  if (feature.unknown_policy === "DEFAULT") {
    return settings.default_policy === "BLOCK" ? "BLOCK" : "ALLOW";
  }
  return "BLOCK";
}

function findCustomRule(domain: string, rules: Rule[]): Rule | null {
  const active = rules.filter((r) => r.enabled !== 0 && r.enabled !== false);
  const allow = active.filter((r) => r.type === "ALLOW");
  if (DNSFilter.findMatch(domain, allow)) return DNSFilter.findMatch(domain, allow);
  const redirect = active.filter((r) => r.type === "REDIRECT");
  const redirectMatch = DNSFilter.findMatch(domain, redirect);
  if (redirectMatch) return redirectMatch;
  const block = active.filter((r) => r.type === "BLOCK");
  return DNSFilter.findMatch(domain, block);
}

async function learnedAcrossSources(
  model: DomainDecisionModel,
  profileId: string,
  endpoints: NextDnsEndpointConfig[],
  domain: string
): Promise<{ byId: Map<string, StoredVerdict>; anyBlock: boolean }> {
  const byId = new Map<string, StoredVerdict>();
  let anyBlock = false;
  for (const endpoint of endpoints) {
    const fp = await fingerprintClassifierConfig(endpoint.url);
    const verdict = (await model.getLearned(profileId, fp, domain))?.verdict ?? null;
    if (verdict) byId.set(endpoint.id, verdict);
    if (verdict === "BLOCK") anyBlock = true;
  }
  return { byId, anyBlock };
}

export async function previewDomainDecision(opts: {
  db: D1Database;
  profileId: string;
  settings: ProfileSettings;
  rules: Rule[];
  input: unknown;
  probeClassifier?: boolean;
}): Promise<DomainDecisionPreview | { error: string }> {
  const normalized = normalizeDecisionHostname(opts.input);
  if ("error" in normalized) return normalized;

  const feature = readDomainDecisionSettings(opts.settings);
  const custom = findCustomRule(normalized.hostname, opts.rules);
  const model = new DomainDecisionModel(opts.db);
  const failover = readFailoverSettings(opts.settings);
  const endpoints = resolvedEndpoints(opts.settings);
  const active = multiEndpointFailoverEnabled(failover) || healthChecksEnabled(failover)
    ? (await selectActiveSource({
      db: opts.db,
      profileId: opts.profileId,
      failover,
      endpoints,
      allowRetest: false
    })).endpoint
    : null;
  const classifierUrl = active?.url || feature.classifier_url;

  let override: StoredVerdict | null = null;
  let learned: StoredVerdict | null = null;
  try {
    override = (await model.getOverride(opts.profileId, normalized.hostname))?.verdict ?? null;
    if (classifierUrl) {
      const fp = await fingerprintClassifierConfig(classifierUrl);
      learned = (await model.getLearned(opts.profileId, fp, normalized.hostname))?.verdict ?? null;
    }
    if ((multiEndpointFailoverEnabled(failover) || healthChecksEnabled(failover)) && endpoints.length) {
      const across = await learnedAcrossSources(model, opts.profileId, endpoints, normalized.hostname);
      if (across.anyBlock) learned = "BLOCK";
    }
  } catch {
    return { error: "authorization_store_unavailable" };
  }

  let observed: ClassificationResult | null = null;
  let observed_status: DomainDecisionPreview["observed_status"] = "skipped";
  if (opts.probeClassifier !== false && classifierUrl) {
    observed_status = "available";
    try {
      observed = await classifyDomain(classifierUrl, normalized.hostname, {
        db: opts.db,
        profileId: opts.profileId
      });
      if (observed.verdict === "UNKNOWN" && observed.comparison === "unavailable") {
        observed_status = "unavailable";
      }
    } catch {
      observed = { verdict: "UNKNOWN", reliability: "none", comparison: "unavailable" };
      observed_status = "unavailable";
    }
  } else if (!classifierUrl) {
    observed_status = "unavailable";
  }

  let effective_action: DomainDecisionPreview["effective_action"] = "UNCHANGED";
  let resolution_path: ResolutionPath = feature.enabled ? "unknown_policy" : "feature_disabled";

  if (custom) {
    effective_action = custom.type === "REDIRECT" ? "REDIRECT" : custom.type;
    resolution_path = "custom_rule";
  } else if (!feature.enabled) {
    effective_action = "UNCHANGED";
    resolution_path = "feature_disabled";
  } else if (override) {
    effective_action = override;
    resolution_path = "manual_override";
  } else if (learned === "BLOCK") {
    effective_action = "BLOCK";
    resolution_path = "learned_block";
  } else if (learned === "ALLOW") {
    effective_action = "ALLOW";
    resolution_path = "learned_allow";
  } else if (!feature.learning_enabled) {
    effective_action = unknownAction(feature, opts.settings);
    resolution_path = "unavailable";
  } else if (observed?.verdict === "BLOCK") {
    effective_action = "BLOCK";
    resolution_path = "classifier_block";
  } else if (observed?.verdict === "ALLOW") {
    effective_action = "ALLOW";
    resolution_path = "classifier_allow";
  } else {
    effective_action = unknownAction(feature, opts.settings);
    resolution_path = observed_status === "unavailable" ? "unavailable" : "unknown_policy";
  }

  return {
    hostname: normalized.hostname,
    discarded_path: normalized.discardedPath,
    feature_enabled: feature.enabled,
    learning_enabled: feature.learning_enabled,
    classifier_configured: Boolean(classifierUrl),
    observed,
    observed_status,
    learned_verdict: learned,
    manual_override: override,
    custom_rule: custom ? { type: custom.type, pattern: custom.pattern } : null,
    custom_rule_conflict: Boolean(custom && override && custom.type !== "REDIRECT" && custom.type !== override),
    effective_action,
    resolution_path,
    unknown_policy: feature.unknown_policy
  };
}

/**
 * Live DNS decision for an already-normalized query name.
 * Existing custom rules must be applied by the caller before this function.
 */
export async function resolveLiveDomainDecision(opts: {
  db: D1Database;
  profileId: string;
  settings: ProfileSettings;
  domain: string;
  context?: Context;
}): Promise<LiveDecision | null> {
  const feature = readDomainDecisionSettings(opts.settings);
  if (!feature.enabled) return null;

  const normalized = normalizeDecisionHostname(opts.domain);
  if ("error" in normalized) {
    return { action: feature.unknown_policy === "FAIL" ? "FAIL" : "BLOCK", path: "unknown_policy" };
  }

  const model = new DomainDecisionModel(opts.db);
  const failover = readFailoverSettings(opts.settings);
  const failoverOn = multiEndpointFailoverEnabled(failover) || healthChecksEnabled(failover);
  const endpoints = resolvedEndpoints(opts.settings);

  let override: StoredVerdict | null = null;
  let learned: StoredVerdict | null = null;
  let fp = "";
  let active: NextDnsEndpointConfig | null = null;

  try {
    override = (await model.getOverride(opts.profileId, normalized.hostname))?.verdict ?? null;
    if (!failoverOn) {
      if (feature.classifier_url) {
        fp = await fingerprintClassifierConfig(feature.classifier_url);
        learned = (await model.getLearned(opts.profileId, fp, normalized.hostname))?.verdict ?? null;
      }
    } else {
      const across = await learnedAcrossSources(model, opts.profileId, endpoints, normalized.hostname);
      if (across.anyBlock) {
        learned = "BLOCK";
      } else {
        const selected = await selectActiveSource({
          db: opts.db,
          profileId: opts.profileId,
          failover,
          endpoints,
          allowRetest: false
        });
        active = selected.endpoint;
        if (selected.switched) {
          await pipelineCache.clear(opts.profileId, false, opts.context?.env);
        }
        if (active) {
          fp = await fingerprintClassifierConfig(active.url);
          learned = across.byId.get(active.id) ?? null;
        }
      }
    }
  } catch {
    return { action: "FAIL", path: "unavailable" };
  }

  if (override === "BLOCK") return { action: "BLOCK", path: "manual_override" };
  if (override === "ALLOW") return { action: "ALLOW", path: "manual_override" };
  if (learned === "BLOCK") return { action: "BLOCK", path: "learned_block" };
  if (learned === "ALLOW") return { action: "ALLOW", path: "learned_allow" };

  if (!failoverOn) {
    if (!feature.learning_enabled || !feature.classifier_url) {
      return {
        action: unknownAction(feature, opts.settings),
        path: "unavailable"
      };
    }

    let classified: ClassificationResult;
    try {
      classified = await classifyDomain(feature.classifier_url, normalized.hostname, {
        db: opts.db,
        profileId: opts.profileId
      }, opts.context);
    } catch {
      classified = { verdict: "UNKNOWN", reliability: "none", comparison: "unavailable" };
    }

    if (classified.verdict === "BLOCK" || classified.verdict === "ALLOW") {
      try {
        await model.upsertLearned(opts.profileId, fp, normalized.hostname, classified.verdict);
      } catch {
        return { action: "FAIL", path: "unavailable" };
      }
      return {
        action: classified.verdict,
        path: classified.verdict === "BLOCK" ? "classifier_block" : "classifier_allow",
        persistLearned: classified.verdict
      };
    }

    return {
      action: unknownAction(feature, opts.settings),
      path: classified.comparison === "unavailable" ? "unavailable" : "unknown_policy"
    };
  }

  if (!feature.learning_enabled) {
    return {
      action: unknownAction(feature, opts.settings),
      path: "unavailable"
    };
  }

  const ordered = endpoints.filter((row) => row.enabled);
  const startIndex = active ? Math.max(0, ordered.findIndex((row) => row.id === active!.id)) : 0;
  const candidates = ordered.slice(startIndex).concat(ordered.slice(0, startIndex));
  const deadline = failoverNowMs() + CLASSIFY_FAILOVER_DEADLINE_MS;
  let lastUnavailable = false;

  for (const endpoint of candidates) {
    const mayLearn = await sourceMayLearnAllow(opts.db, opts.profileId, endpoint, failover);
    if (!mayLearn && healthChecksEnabled(failover)) {
      lastUnavailable = true;
      continue;
    }
    let classified: ClassificationResult;
    try {
      classified = await classifyDomainWithDeadline(endpoint.url, normalized.hostname, deadline, {
        db: opts.db,
        profileId: opts.profileId
      }, opts.context);
    } catch {
      classified = { verdict: "UNKNOWN", reliability: "none", comparison: "unavailable" };
    }
    if (classified.comparison === "unavailable") {
      lastUnavailable = true;
      continue;
    }
    if (classified.verdict === "BLOCK" || classified.verdict === "ALLOW") {
      if (classified.verdict === "ALLOW" && !mayLearn) {
        lastUnavailable = true;
        continue;
      }
      try {
        const endpointFp = await fingerprintClassifierConfig(endpoint.url);
        await model.upsertLearned(opts.profileId, endpointFp, normalized.hostname, classified.verdict);
      } catch {
        return { action: "FAIL", path: "unavailable" };
      }
      return {
        action: classified.verdict,
        path: classified.verdict === "BLOCK" ? "classifier_block" : "classifier_allow",
        persistLearned: classified.verdict
      };
    }
  }

  return {
    action: unknownAction(feature, opts.settings),
    path: lastUnavailable ? "unavailable" : "unknown_policy"
  };
}
