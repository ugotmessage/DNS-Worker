import { D1Database } from "@cloudflare/workers-types";
import { Context, ProfileSettings, Rule } from "../../types";
import { DNSFilter } from "../filtering";
import { DomainDecisionModel, StoredVerdict } from "../../models/domainDecision";
import { GOOGLE_DOH_RESOLVER_URL } from "./constants";
import { classifyObservations, ClassificationResult } from "./classify";
import { fingerprintClassifierConfig } from "./fingerprint";
import { normalizeDecisionHostname } from "./normalize";
import { DnsObservation } from "./observe";
import { noteClassifierCall, probeDnsEndpoint } from "./probe";
import { readDomainDecisionSettings } from "./settings";
import { isNextDnsUrl, type NextDnsQuotaScope } from "../nextdnsQuota";
import { markAskedNextDns } from "../decisionStats";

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
  unknown_policy: "BLOCK" | "FAIL";
}

export interface LiveDecision {
  action: "BLOCK" | "ALLOW" | "FAIL";
  path: ResolutionPath;
  persistLearned?: StoredVerdict;
}

const inflightClassifications = new Map<string, Promise<ClassificationResult>>();

export function resetDomainDecisionInflightForTests(): void {
  inflightClassifications.clear();
}

async function classifyDomain(
  classifierUrl: string,
  domain: string,
  quota?: NextDnsQuotaScope,
  context?: Context
): Promise<ClassificationResult> {
  if (isNextDnsUrl(classifierUrl)) markAskedNextDns(context, classifierUrl);
  const key = `${classifierUrl}\0${domain}`;
  const existing = inflightClassifications.get(key);
  if (existing) return existing;

  const pending = (async () => {
    noteClassifierCall();
    const classifierA = await probeDnsEndpoint(classifierUrl, domain, "A", quota, context);
    let classifierObs: DnsObservation = classifierA;
    if (classifierA.ok && classifierA.rcode === 0 && classifierA.answers.every((a) => a.type !== "A" && a.type !== "AAAA")) {
      const classifierAaaa = await probeDnsEndpoint(classifierUrl, domain, "AAAA", quota, context);
      if (classifierAaaa.ok) classifierObs = classifierAaaa.answers.length ? classifierAaaa : classifierA;
    }

    const needsOrdinary =
      classifierObs.ok &&
      (classifierObs.rcode === 3 ||
        (classifierObs.rcode === 0 &&
          !classifierObs.answers.some((a) => a.type === "A" || a.type === "AAAA")));

    let ordinary: DnsObservation | null = null;
    if (needsOrdinary) {
      const ordinaryA = await probeDnsEndpoint(GOOGLE_DOH_RESOLVER_URL, domain, "A", undefined, context);
      ordinary = ordinaryA;
      if (ordinaryA.ok && ordinaryA.rcode === 0 && !ordinaryA.answers.some((a) => a.type === "A" || a.type === "AAAA")) {
        ordinary = await probeDnsEndpoint(GOOGLE_DOH_RESOLVER_URL, domain, "AAAA", undefined, context);
      }
    }

    return classifyObservations(classifierObs, ordinary);
  })().finally(() => {
    inflightClassifications.delete(key);
  });

  inflightClassifications.set(key, pending);
  return pending;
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

  let override: StoredVerdict | null = null;
  let learned: StoredVerdict | null = null;
  try {
    override = (await model.getOverride(opts.profileId, normalized.hostname))?.verdict ?? null;
    if (feature.classifier_url) {
      const fp = await fingerprintClassifierConfig(feature.classifier_url);
      learned = (await model.getLearned(opts.profileId, fp, normalized.hostname))?.verdict ?? null;
    }
  } catch {
    return { error: "authorization_store_unavailable" };
  }

  let observed: ClassificationResult | null = null;
  let observed_status: DomainDecisionPreview["observed_status"] = "skipped";
  if (opts.probeClassifier !== false && feature.classifier_url) {
    observed_status = "available";
    try {
      observed = await classifyDomain(feature.classifier_url, normalized.hostname, {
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
  } else if (!feature.classifier_url) {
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
    // Match live DNS: with learning off, unknown names follow unknown_policy.
    effective_action = feature.unknown_policy === "FAIL" ? "FAIL" : "BLOCK";
    resolution_path = "unavailable";
  } else if (observed?.verdict === "BLOCK") {
    effective_action = "BLOCK";
    resolution_path = "classifier_block";
  } else if (observed?.verdict === "ALLOW") {
    effective_action = "ALLOW";
    resolution_path = "classifier_allow";
  } else {
    effective_action = feature.unknown_policy === "FAIL" ? "FAIL" : "BLOCK";
    resolution_path = observed_status === "unavailable" ? "unavailable" : "unknown_policy";
  }

  return {
    hostname: normalized.hostname,
    discarded_path: normalized.discardedPath,
    feature_enabled: feature.enabled,
    learning_enabled: feature.learning_enabled,
    classifier_configured: Boolean(feature.classifier_url),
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
  let override: StoredVerdict | null = null;
  let learned: StoredVerdict | null = null;
  let fp = "";

  try {
    override = (await model.getOverride(opts.profileId, normalized.hostname))?.verdict ?? null;
    if (feature.classifier_url) {
      fp = await fingerprintClassifierConfig(feature.classifier_url);
      learned = (await model.getLearned(opts.profileId, fp, normalized.hostname))?.verdict ?? null;
    }
  } catch {
    // Fail closed: never downgrade to unfiltered resolution on store errors.
    return { action: "FAIL", path: "unavailable" };
  }

  if (override === "BLOCK") return { action: "BLOCK", path: "manual_override" };
  if (override === "ALLOW") return { action: "ALLOW", path: "manual_override" };
  if (learned === "BLOCK") return { action: "BLOCK", path: "learned_block" };
  if (learned === "ALLOW") return { action: "ALLOW", path: "learned_allow" };

  if (!feature.learning_enabled || !feature.classifier_url) {
    return {
      action: feature.unknown_policy === "FAIL" ? "FAIL" : "BLOCK",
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

  // UNKNOWN / unavailable / ambiguous: never poison learned ALLOW records.
  return {
    action: feature.unknown_policy === "FAIL" ? "FAIL" : "BLOCK",
    path: classified.comparison === "unavailable" ? "unavailable" : "unknown_policy"
  };
}
