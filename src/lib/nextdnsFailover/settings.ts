import { ProfileSettings } from "../../types";
import { normalizeDecisionHostname } from "../domainDecisions/normalize";
import { readDomainDecisionSettings, validateClassifierUrl } from "../domainDecisions/settings";
import { normalizeNextDnsUrl } from "../nextdnsQuota";
import {
  DEFAULT_BACKUP_HEALTH_INTERVAL_SEC,
  DEFAULT_PRIMARY_HEALTH_INTERVAL_SEC,
  MAX_HEALTH_INTERVAL_SEC,
  MIN_HEALTH_INTERVAL_SEC
} from "./constants";
import { validatePinnedNextDnsUrl } from "./hosts";

export interface NextDnsEndpointConfig {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  order: number;
  account_group: string;
}

export interface NextDnsHealthConfig {
  expected_block_domain: string;
  /** Optional: routine checks probe only the block domain. The allow
   * domain is probed at baseline setup, on abnormal results, and on
   * manual checks to catch "everything is blocked" misconfiguration. */
  expected_allow_domain?: string;
  primary_interval_sec: number;
  backup_interval_sec: number;
}

export interface NextDnsQuotaPolicy {
  monthly_budget?: number;
  auto_failover_on_threshold: boolean;
  designated_backup_id?: string;
  alert_threshold: number;
}

export interface NextDnsTelegramPublicConfig {
  enabled: boolean;
  chat_id: string;
}

export interface NextDnsFailoverSettings {
  endpoints: NextDnsEndpointConfig[];
  health?: NextDnsHealthConfig;
  quota: NextDnsQuotaPolicy;
  telegram: NextDnsTelegramPublicConfig;
}

const ENDPOINT_ID_RE = /^[A-Za-z0-9_-]{1,32}$/;
const GROUP_RE = /^[A-Za-z0-9._-]{1,64}$/;

export function failoverFieldsFromRaw(raw: ProfileSettings["domain_decisions"] | Record<string, unknown> | null | undefined): Record<string, unknown> {
  if (!raw || typeof raw !== "object") return {};
  const src = raw as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  if (src.endpoints !== undefined) out.endpoints = src.endpoints;
  if (src.health !== undefined) out.health = src.health;
  if (src.quota !== undefined) out.quota = src.quota;
  if (src.telegram !== undefined) out.telegram = src.telegram;
  return out;
}

export function mergeDomainDecisionPayload(
  incoming: unknown,
  previous: ProfileSettings["domain_decisions"] | undefined
): unknown {
  if (!incoming || typeof incoming !== "object" || Array.isArray(incoming)) return incoming;
  const next = { ...(incoming as Record<string, unknown>) };
  const prev = failoverFieldsFromRaw(previous);
  if (next.endpoints === undefined && prev.endpoints !== undefined) next.endpoints = prev.endpoints;
  if (next.health === undefined && prev.health !== undefined) next.health = prev.health;
  if (next.quota === undefined && prev.quota !== undefined) next.quota = prev.quota;
  if (next.telegram === undefined && prev.telegram !== undefined) next.telegram = prev.telegram;
  return next;
}

function sanitizeInterval(value: unknown, fallback: number): number | null {
  if (value === undefined || value === null || value === "") return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n < MIN_HEALTH_INTERVAL_SEC || n > MAX_HEALTH_INTERVAL_SEC) return null;
  return n;
}

export function sanitizeHealthDomain(value: unknown): string | null {
  const normalized = normalizeDecisionHostname(value);
  if ("error" in normalized) return null;
  return normalized.hostname;
}

export function sanitizeNextDnsEndpoints(input: unknown): { ok: true; value: NextDnsEndpointConfig[] } | { ok: false; error: string } {
  if (input === undefined || input === null) return { ok: true, value: [] };
  if (!Array.isArray(input)) return { ok: false, error: "invalid_endpoints" };
  if (input.length > 8) return { ok: false, error: "too_many_endpoints" };
  const seenIds = new Set<string>();
  const seenUrls = new Set<string>();
  const endpoints: NextDnsEndpointConfig[] = [];
  for (let i = 0; i < input.length; i++) {
    const row = input[i];
    if (!row || typeof row !== "object" || Array.isArray(row)) {
      return { ok: false, error: "invalid_endpoint" };
    }
    const raw = row as Record<string, unknown>;
    const id = typeof raw.id === "string" && raw.id.trim() ? raw.id.trim() : `ep${i + 1}`;
    if (!ENDPOINT_ID_RE.test(id) || seenIds.has(id)) {
      return { ok: false, error: "invalid_endpoint_id" };
    }
    seenIds.add(id);
    const name = typeof raw.name === "string" ? raw.name.trim() : "";
    if (!name || name.length > 64) {
      return { ok: false, error: "invalid_endpoint_name" };
    }
    const checked = validatePinnedNextDnsUrl(raw.url);
    if (!checked.ok) return checked;
    if (seenUrls.has(checked.url)) {
      return { ok: false, error: "duplicate_endpoint_url" };
    }
    seenUrls.add(checked.url);
    const orderRaw = raw.order === undefined ? i : Number(raw.order);
    if (!Number.isInteger(orderRaw) || orderRaw < 0 || orderRaw > 99) {
      return { ok: false, error: "invalid_endpoint_order" };
    }
    const group = typeof raw.account_group === "string" && raw.account_group.trim()
      ? raw.account_group.trim()
      : "default";
    if (!GROUP_RE.test(group)) {
      return { ok: false, error: "invalid_account_group" };
    }
    endpoints.push({
      id,
      name,
      url: checked.url,
      enabled: raw.enabled !== false,
      order: orderRaw,
      account_group: group
    });
  }
  endpoints.sort((a, b) => a.order - b.order || a.id.localeCompare(b.id));
  return { ok: true, value: endpoints };
}

export function sanitizeHealthConfig(input: unknown, required: boolean): { ok: true; value?: NextDnsHealthConfig } | { ok: false; error: string } {
  if (input === undefined || input === null || input === "") {
    if (required) return { ok: false, error: "health_domains_required" };
    return { ok: true };
  }
  if (typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "invalid_health_config" };
  }
  const raw = input as Record<string, unknown>;
  const block = raw.expected_block_domain;
  const allow = raw.expected_allow_domain;
  if (!block && !allow && !required) return { ok: true };
  const blockHost = sanitizeHealthDomain(block);
  const allowHost = allow ? sanitizeHealthDomain(allow) : null;
  // The block domain is the test question; the allow domain is optional.
  if (!blockHost || (allow && !allowHost)) {
    return { ok: false, error: "invalid_health_domains" };
  }
  if (blockHost === allowHost) {
    return { ok: false, error: "health_domains_must_differ" };
  }
  const primary = sanitizeInterval(raw.primary_interval_sec, DEFAULT_PRIMARY_HEALTH_INTERVAL_SEC);
  const backup = sanitizeInterval(raw.backup_interval_sec, DEFAULT_BACKUP_HEALTH_INTERVAL_SEC);
  if (primary === null || backup === null) {
    return { ok: false, error: "invalid_health_interval" };
  }
  return {
    ok: true,
    value: {
      expected_block_domain: blockHost,
      ...(allowHost ? { expected_allow_domain: allowHost } : {}),
      primary_interval_sec: primary,
      backup_interval_sec: backup
    }
  };
}

export function sanitizeQuotaPolicy(input: unknown): { ok: true; value: NextDnsQuotaPolicy } | { ok: false; error: string } {
  const defaults: NextDnsQuotaPolicy = {
    auto_failover_on_threshold: false,
    alert_threshold: 0.8
  };
  if (input === undefined || input === null) return { ok: true, value: defaults };
  if (typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "invalid_quota_policy" };
  }
  const raw = input as Record<string, unknown>;
  let monthly_budget: number | undefined;
  if (raw.monthly_budget !== undefined && raw.monthly_budget !== null && raw.monthly_budget !== "") {
    const n = Number(raw.monthly_budget);
    if (!Number.isInteger(n) || n < 1 || n > 10_000_000) {
      return { ok: false, error: "invalid_monthly_budget" };
    }
    monthly_budget = n;
  }
  let alert_threshold = 0.8;
  if (raw.alert_threshold !== undefined && raw.alert_threshold !== null && raw.alert_threshold !== "") {
    const n = Number(raw.alert_threshold);
    if (!Number.isFinite(n) || n <= 0 || n > 1) {
      return { ok: false, error: "invalid_alert_threshold" };
    }
    alert_threshold = n;
  }
  const auto = raw.auto_failover_on_threshold === true;
  const designated = typeof raw.designated_backup_id === "string" ? raw.designated_backup_id.trim() : "";
  if (auto && !designated) {
    return { ok: false, error: "designated_backup_required" };
  }
  if (designated && !ENDPOINT_ID_RE.test(designated)) {
    return { ok: false, error: "invalid_designated_backup" };
  }
  return {
    ok: true,
    value: {
      monthly_budget,
      auto_failover_on_threshold: auto,
      designated_backup_id: designated || undefined,
      alert_threshold
    }
  };
}

export function sanitizeTelegramPublicConfig(input: unknown): { ok: true; value: NextDnsTelegramPublicConfig } | { ok: false; error: string } {
  const defaults: NextDnsTelegramPublicConfig = { enabled: false, chat_id: "" };
  if (input === undefined || input === null) return { ok: true, value: defaults };
  if (typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "invalid_telegram_config" };
  }
  const raw = input as Record<string, unknown>;
  const chat_id = typeof raw.chat_id === "string" ? raw.chat_id.trim() : "";
  if (chat_id && !/^-?\d{1,20}$/.test(chat_id)) {
    return { ok: false, error: "invalid_telegram_chat_id" };
  }
  const enabled = raw.enabled === true;
  if (enabled && !chat_id) {
    return { ok: false, error: "telegram_chat_id_required" };
  }
  return { ok: true, value: { enabled, chat_id } };
}

export function sanitizeFailoverSettings(input: unknown): { ok: true; value: NextDnsFailoverSettings } | { ok: false; error: string } {
  const raw = input && typeof input === "object" && !Array.isArray(input) ? (input as Record<string, unknown>) : {};
  const endpoints = sanitizeNextDnsEndpoints(raw.endpoints);
  if (!endpoints.ok) return endpoints;
  // Health test domains are picked by the system from learned verdicts;
  // a stored health config is only the materialized result (or a manual
  // override). Multiple endpoints never require manual domains.
  const health = sanitizeHealthConfig(raw.health, false);
  if (!health.ok) return health;
  const quota = sanitizeQuotaPolicy(raw.quota);
  if (!quota.ok) return quota;
  if (quota.value.designated_backup_id && !endpoints.value.some((row) => row.id === quota.value.designated_backup_id)) {
    return { ok: false, error: "designated_backup_missing" };
  }
  const telegram = sanitizeTelegramPublicConfig(raw.telegram);
  if (!telegram.ok) return telegram;
  return {
    ok: true,
    value: {
      endpoints: endpoints.value,
      health: health.value,
      quota: quota.value,
      telegram: telegram.value
    }
  };
}

export function readFailoverSettings(settings: ProfileSettings | null | undefined): NextDnsFailoverSettings {
  const raw = settings?.domain_decisions as Record<string, unknown> | undefined;
  const sanitized = sanitizeFailoverSettings(raw || {});
  if (sanitized.ok) return sanitized.value;
  return {
    endpoints: [],
    quota: { auto_failover_on_threshold: false, alert_threshold: 0.8 },
    telegram: { enabled: false, chat_id: "" }
  };
}

export function healthChecksEnabled(failover: NextDnsFailoverSettings): boolean {
  return Boolean(failover.health?.expected_block_domain);
}

export function multiEndpointFailoverEnabled(failover: NextDnsFailoverSettings): boolean {
  return failover.endpoints.filter((row) => row.enabled).length > 0 && healthChecksEnabled(failover);
}

export function orderedEnabledEndpoints(failover: NextDnsFailoverSettings): NextDnsEndpointConfig[] {
  return failover.endpoints.filter((row) => row.enabled).sort((a, b) => a.order - b.order || a.id.localeCompare(b.id));
}

export function implicitLegacyEndpoint(settings: ProfileSettings | null | undefined): NextDnsEndpointConfig | null {
  const feature = readDomainDecisionSettings(settings);
  const url = feature.classifier_url || "";
  if (!url) return null;
  const stored = url.trim();
  const pinned = validatePinnedNextDnsUrl(stored);
  const legacyChecked = validateClassifierUrl(stored);
  if (!pinned.ok && !legacyChecked.ok) return null;
  return {
    id: "legacy",
    name: "NextDNS",
    url: stored,
    enabled: true,
    order: 0,
    account_group: "default"
  };
}

export function resolvedEndpoints(settings: ProfileSettings | null | undefined): NextDnsEndpointConfig[] {
  const failover = readFailoverSettings(settings);
  const enabled = orderedEnabledEndpoints(failover);
  if (enabled.length) return enabled;
  const implicit = implicitLegacyEndpoint(settings);
  return implicit ? [implicit] : [];
}

export function endpointsForHealth(settings: ProfileSettings | null | undefined): NextDnsEndpointConfig[] {
  const failover = readFailoverSettings(settings);
  if (!healthChecksEnabled(failover)) return [];
  return resolvedEndpoints(settings);
}

export function endpointNameForUrl(settings: ProfileSettings | null | undefined, url: string | null | undefined): string | null {
  if (!url) return null;
  const normalized = normalizeNextDnsUrl(url) || url.trim();
  const failover = readFailoverSettings(settings);
  for (const endpoint of failover.endpoints) {
    if (endpoint.url === normalized || endpoint.url === url.trim()) return endpoint.name;
  }
  const implicit = implicitLegacyEndpoint(settings);
  if (implicit && (implicit.url === normalized || implicit.url === url.trim())) return implicit.name;
  return null;
}

export function configuredClassifierUrls(settings: ProfileSettings | null | undefined): string[] {
  const urls = new Set<string>();
  const feature = readDomainDecisionSettings(settings);
  if (feature.classifier_url) urls.add(feature.classifier_url.trim());
  for (const endpoint of resolvedEndpoints(settings)) {
    urls.add(endpoint.url);
  }
  return Array.from(urls);
}

export function persistableDomainDecisions(
  legacy: {
    enabled: boolean;
    classifier_url?: string;
    learning_enabled: boolean;
    unknown_policy: "BLOCK" | "FAIL" | "ALLOW";
  },
  failover: NextDnsFailoverSettings
): ProfileSettings["domain_decisions"] {
  const primary = orderedEnabledEndpoints(failover)[0];
  return {
    enabled: legacy.enabled,
    classifier_url: primary?.url || legacy.classifier_url,
    learning_enabled: legacy.learning_enabled,
    unknown_policy: legacy.unknown_policy,
    ...(failover.endpoints.length ? { endpoints: failover.endpoints } : {}),
    ...(failover.health ? { health: failover.health } : {}),
    quota: failover.quota,
    telegram: failover.telegram
  } as ProfileSettings["domain_decisions"];
}
