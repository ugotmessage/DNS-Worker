import { ProfileSettings } from "../../types";
import { isSafeUrl } from "../../utils/validator";
import { normalizeNextDnsUrl } from "../nextdnsQuota";
import {
  DEFAULT_UNKNOWN_POLICY,
  DOMAIN_DECISION_UNKNOWN_POLICIES,
  DomainDecisionUnknownPolicy,
  GOOGLE_DOH_RESOLVER_URL
} from "./constants";

export interface DomainDecisionSettings {
  enabled: boolean;
  classifier_url?: string;
  learning_enabled: boolean;
  unknown_policy: DomainDecisionUnknownPolicy;
}

function defaultNextDnsClassifier(settings: ProfileSettings | null | undefined): string {
  const upstream = Array.isArray(settings?.upstream) ? settings.upstream[0] : "";
  const normalized = normalizeNextDnsUrl(upstream);
  if (!normalized) return "";
  const checked = validateClassifierUrl(normalized);
  return checked.ok ? checked.url : "";
}

/** Legacy "DEFAULT" (follow default policy) reads as ALLOW; writes use ALLOW. */
export function normalizeUnknownPolicy(raw: unknown): DomainDecisionUnknownPolicy | null {
  if (raw === "DEFAULT") return "ALLOW";
  return DOMAIN_DECISION_UNKNOWN_POLICIES.includes(raw as DomainDecisionUnknownPolicy)
    ? (raw as DomainDecisionUnknownPolicy)
    : null;
}

export function readDomainDecisionSettings(settings: ProfileSettings | null | undefined): DomainDecisionSettings {
  const raw = settings?.domain_decisions;
  const defaultClassifier = defaultNextDnsClassifier(settings);
  // A NextDNS upstream turns the decision layer on unless the profile explicitly disables it.
  const enabled = raw?.enabled === undefined ? Boolean(defaultClassifier) : Boolean(raw.enabled);
  const configuredClassifier = typeof raw?.classifier_url === "string" ? raw.classifier_url.trim() : "";
  const classifier_url = configuredClassifier || (enabled ? defaultClassifier : "");
  const learning_enabled = raw?.learning_enabled === undefined
    ? enabled && Boolean(classifier_url)
    : Boolean(raw.learning_enabled) && enabled && Boolean(classifier_url);
  const unknown_policy = normalizeUnknownPolicy(raw?.unknown_policy) ?? DEFAULT_UNKNOWN_POLICY;
  return {
    enabled,
    classifier_url: classifier_url || undefined,
    learning_enabled,
    unknown_policy
  };
}

export function validateClassifierUrl(url: unknown): { ok: true; url: string } | { ok: false; error: string } {
  if (typeof url !== "string") {
    return { ok: false, error: "invalid_classifier_url" };
  }
  const trimmed = url.trim();
  if (!trimmed) {
    return { ok: false, error: "invalid_classifier_url" };
  }
  if (!trimmed.startsWith("https://")) {
    return { ok: false, error: "classifier_https_required" };
  }
  if (!isSafeUrl(trimmed)) {
    return { ok: false, error: "unsafe_classifier_url" };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) {
      return { ok: false, error: "unsafe_classifier_url" };
    }
    const host = parsed.hostname.replace(/\.+$/, "").toLowerCase();
    if (host === "dns.google" || trimmed.replace(/\/+$/, "") === GOOGLE_DOH_RESOLVER_URL) {
      return { ok: false, error: "classifier_must_differ_from_resolver" };
    }
  } catch {
    return { ok: false, error: "invalid_classifier_url" };
  }
  return { ok: true, url: trimmed };
}

export function sanitizeDomainDecisionSettings(input: unknown): { ok: true; value: DomainDecisionSettings } | { ok: false; error: string } {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "invalid_domain_decisions" };
  }
  const raw = input as Record<string, unknown>;
  const enabled = raw.enabled === true;
  let classifier_url: string | undefined;
  if (raw.classifier_url !== undefined && raw.classifier_url !== null && raw.classifier_url !== "") {
    const checked = validateClassifierUrl(raw.classifier_url);
    if (!checked.ok) return checked;
    classifier_url = checked.url;
  }
  const learning_enabled = raw.learning_enabled === true;
  if (learning_enabled && !classifier_url) {
    return { ok: false, error: "classifier_required_for_learning" };
  }
  let unknown_policy: DomainDecisionUnknownPolicy = DEFAULT_UNKNOWN_POLICY;
  if (raw.unknown_policy !== undefined) {
    const normalized = normalizeUnknownPolicy(raw.unknown_policy);
    if (!normalized) {
      return { ok: false, error: "invalid_unknown_policy" };
    }
    unknown_policy = normalized;
  }
  return {
    ok: true,
    value: {
      enabled,
      classifier_url,
      learning_enabled: learning_enabled && enabled && Boolean(classifier_url),
      unknown_policy
    }
  };
}
