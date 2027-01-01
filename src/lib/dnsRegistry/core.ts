/**
 * Account-level DNS registry: pure helpers (normalization, kinds, built-ins).
 *
 * Source of truth split:
 * - User-owned DNS entries live in the `dns_registry` table (owner-scoped).
 * - Built-in presets stay in code, are read-only, and are referenced by
 *   stable `builtin:` ids. They never enter the database.
 * - Profiles store references (`settings.dns_refs`); legacy URL fields are
 *   materialized from the references so the existing pipeline/failover
 *   engine keeps working and rollback stays possible.
 */
import { getPresetUpstreams } from "../../constants/presets";
import { GOOGLE_DOH_RESOLVER_URL } from "../domainDecisions/constants";
import { normalizeNextDnsUrl } from "../nextdnsQuota";
import { validatePinnedNextDnsUrl } from "../nextdnsFailover/hosts";
import { isSafeUrl } from "../../utils/validator";

/**
 * `kind` names what an entry is. For filtering entries it is the filtering
 * provider: today only "nextdns" exists. Adding another DNS filtering
 * provider means a new kind here plus wiring its classification probe
 * (src/lib/dnsRegistry/health.ts, src/lib/nextdnsFailover/classify.ts) and
 * quota accounting (src/lib/nextdnsQuota.ts); the UI already speaks in
 * generic "DNS filtering" terms and only shows the provider as a badge.
 */
export type DnsKind = "nextdns" | "doh" | "dot" | "classic";

/** Kinds that provide DNS filtering (the "teacher" role in a profile). */
export function isFilteringKind(kind: DnsKind): boolean {
  return kind === "nextdns";
}

/** Selectable per-entry check intervals in seconds; 0 = no periodic check. */
export const CHECK_INTERVAL_OPTIONS_SEC = [300, 900, 1800, 3600, 10800, 0] as const;

export function sanitizeCheckIntervalSec(raw: unknown): { ok: true; value: number | null } | { ok: false } {
  if (raw === null || raw === undefined) return { ok: true, value: null };
  const n = typeof raw === "number" ? raw : Number(raw);
  if (!Number.isInteger(n) || !(CHECK_INTERVAL_OPTIONS_SEC as readonly number[]).includes(n)) {
    return { ok: false };
  }
  return { ok: true, value: n };
}

/**
 * Effective periodic check interval for an entry. An explicit per-entry
 * choice wins (0 disables periodic checks). NULL inherits the legacy
 * behaviour: filtering entries use their account group's primary interval
 * when they are a profile's first filtering reference and the backup
 * interval otherwise; general DNS is hourly.
 */
export function effectiveCheckIntervalSec(
  entry: Pick<DnsRegistryEntry, "kind" | "check_interval_sec" | "builtin">,
  group: { primary_interval_sec: number; backup_interval_sec: number } | null | undefined,
  isPrimaryReference: boolean
): number | null {
  if (entry.builtin) return null;
  if (entry.check_interval_sec !== null && entry.check_interval_sec !== undefined) {
    return entry.check_interval_sec;
  }
  if (isFilteringKind(entry.kind)) {
    return isPrimaryReference
      ? (group?.primary_interval_sec || 900)
      : (group?.backup_interval_sec || 3600);
  }
  return 3600;
}

export interface DnsRegistryEntry {
  id: string;
  owner_id: string;
  name: string;
  url: string;
  normalized_url: string;
  kind: DnsKind;
  account_group: string;
  enabled: boolean;
  health_status: string;
  last_check_at: number | null;
  last_success_at: number | null;
  consecutive_failures: number;
  consecutive_successes: number;
  last_reason: string | null;
  /** Explicit per-entry check interval; null inherits the group interval. */
  check_interval_sec?: number | null;
  /**
   * How filtering was last verified: "manual" account-group test domains
   * or "auto" domains pinned from learned verdicts. The domains actually
   * probed are stored alongside so the UI can show them and auto checks
   * stay on the same domains instead of masking a failure by switching.
   */
  filter_check_source?: "manual" | "auto" | null;
  filter_check_block_domain?: string | null;
  filter_check_allow_domain?: string | null;
  /** What the last round actually probed: "block" only, or "both". */
  filter_check_last_probed?: "block" | "both" | null;
  created_at: number;
  updated_at: number;
  builtin?: boolean;
}

export interface DnsRefs {
  /** Ordered DNS-filtering entry ids (the "teacher" role; provider is per-entry kind). */
  teacher_ids: string[];
  disabled_teacher_ids?: string[];
  /** Ordered allow-resolver entry ids; primary first, then backups. */
  allow_resolver_ids: string[];
  /** General upstream reference (teacher-disabled / paused / whitelist path). */
  upstream_id?: string;
}

export const BUILTIN_GOOGLE_ID = "builtin:google-doh";
export const BUILTIN_CLOUDFLARE_ID = "builtin:cloudflare-doh";
export const DEFAULT_ALLOW_RESOLVER_IDS = [BUILTIN_GOOGLE_ID, BUILTIN_CLOUDFLARE_ID];
export const CLOUDFLARE_DOH_URL = "https://cloudflare-dns.com/dns-query";

const NEXTDNS_ID_RE = /^[0-9a-f]{6}$/i;
const GROUP_RE = /^[A-Za-z0-9._-]{1,64}$/;

export function isBuiltinId(id: string): boolean {
  return typeof id === "string" && id.startsWith("builtin:");
}

function slugifyUrl(url: string): string {
  return url
    .replace(/^[a-z]+:\/\//i, "")
    .replace(/[^a-zA-Z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .toLowerCase()
    .slice(0, 64);
}

/** Built-in read-only entries: Google DoH + the preset upstream list. */
export function builtinDnsEntries(env?: { PRESET_UPSTREAMS?: string }): DnsRegistryEntry[] {
  const seen = new Set<string>();
  const entries: DnsRegistryEntry[] = [];
  const push = (id: string, name: string, url: string) => {
    const normalized = normalizeDnsUrl(url);
    if (!normalized || seen.has(normalized)) return;
    seen.add(normalized);
    entries.push({
      id,
      owner_id: "system",
      name,
      url: normalized,
      normalized_url: normalized,
      kind: dnsKindForUrl(normalized),
      account_group: "builtin",
      enabled: true,
      health_status: "unknown",
      last_check_at: null,
      last_success_at: null,
      consecutive_failures: 0,
      consecutive_successes: 0,
      last_reason: null,
      check_interval_sec: null,
      created_at: 0,
      updated_at: 0,
      builtin: true
    });
  };
  push(BUILTIN_GOOGLE_ID, "Google", GOOGLE_DOH_RESOLVER_URL);
  push(BUILTIN_CLOUDFLARE_ID, "Cloudflare", CLOUDFLARE_DOH_URL);
  for (const preset of getPresetUpstreams(env)) {
    push(`builtin:${slugifyUrl(preset.url)}`, preset.label, preset.url);
  }
  return entries;
}

export function builtinEntryById(
  id: string,
  env?: { PRESET_UPSTREAMS?: string }
): DnsRegistryEntry | null {
  return builtinDnsEntries(env).find((row) => row.id === id) || null;
}

export function builtinEntryByUrl(
  url: string,
  env?: { PRESET_UPSTREAMS?: string }
): DnsRegistryEntry | null {
  const normalized = normalizeDnsUrl(url);
  if (!normalized) return null;
  return builtinDnsEntries(env).find((row) => row.normalized_url === normalized) || null;
}

/**
 * Canonical form used for dedup. Accepts a bare NextDNS 6-char config id,
 * a NextDNS URL, DoH/DoT/classic URLs, or a bare host[:port].
 * Returns "" when the input cannot be a DNS endpoint.
 */
export function normalizeDnsUrl(raw: unknown): string {
  if (typeof raw !== "string") return "";
  let value = raw.trim();
  if (!value) return "";
  if (NEXTDNS_ID_RE.test(value)) {
    value = `https://dns.nextdns.io/${value.toLowerCase()}`;
  }
  const nextDns = normalizeNextDnsUrl(value);
  if (nextDns) return nextDns;
  if (!value.includes("://")) {
    if (value.startsWith("/") || value.includes(" ")) return "";
    value = `tcp://${value}`;
  }
  const schemeMatch = value.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(.*)$/);
  if (!schemeMatch) return "";
  const scheme = schemeMatch[1].toLowerCase();
  if (!["https", "http", "h3", "tls", "dot", "quic", "doq", "tcp", "udp", "sdns"].includes(scheme)) {
    return "";
  }
  if (scheme === "sdns") return value;
  try {
    const parseable = ["tcp", "udp", "tls", "dot"].includes(scheme)
      ? value.replace(/^[a-z]+:\/\//i, "http://")
      : ["quic", "doq", "h3"].includes(scheme)
        ? value.replace(/^[a-z]+:\/\//i, "https://")
        : value;
    const parsed = new URL(parseable);
    if (parsed.username || parsed.password) return "";
    const host = parsed.hostname.replace(/\.+$/, "").toLowerCase();
    if (!host) return "";
    const port = parsed.port ? `:${parsed.port}` : "";
    const path = parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");
    return `${scheme}://${host}${port}${path}${parsed.search || ""}`;
  } catch {
    return "";
  }
}

export function dnsKindForUrl(url: string): DnsKind {
  if (normalizeNextDnsUrl(url)) return "nextdns";
  const scheme = (url.split("://")[0] || "").toLowerCase();
  if (["https", "http", "h3"].includes(scheme)) return "doh";
  if (["tls", "dot", "quic", "doq"].includes(scheme)) return "dot";
  return "classic";
}

export function validateDnsUrl(raw: unknown): { ok: true; url: string; kind: DnsKind } | { ok: false; error: string } {
  const url = normalizeDnsUrl(raw);
  if (!url) return { ok: false, error: "invalid_dns_url" };
  const kind = dnsKindForUrl(url);
  if (kind === "nextdns") {
    const checked = validatePinnedNextDnsUrl(url);
    if (!checked.ok) return checked;
    return { ok: true, url: checked.url, kind };
  }
  if (!isSafeUrl(url)) return { ok: false, error: "unsafe_dns_url" };
  return { ok: true, url, kind };
}

/** Default display name when the user just pastes a URL / NextDNS id. */
export function defaultDnsName(url: string): string {
  const kind = dnsKindForUrl(url);
  if (kind === "nextdns") {
    const id = url.split("/").filter(Boolean).pop() || "";
    return id ? `NextDNS ${id}` : "NextDNS";
  }
  try {
    const host = new URL(url.replace(/^[a-z]+:\/\//i, "https://")).hostname;
    return host || url;
  } catch {
    return url;
  }
}

export function sanitizeAccountGroup(raw: unknown): string | null {
  if (raw === undefined || raw === null || raw === "") return "default";
  if (typeof raw !== "string") return null;
  const group = raw.trim();
  return GROUP_RE.test(group) ? group : null;
}

export function sanitizeDnsName(raw: unknown, fallbackUrl: string): string | null {
  if (raw === undefined || raw === null || raw === "") return defaultDnsName(fallbackUrl);
  if (typeof raw !== "string") return null;
  const name = raw.trim();
  if (!name || name.length > 64) return null;
  return name;
}

/** Mask a NextDNS config id for display; other URLs are shown as host only. */
export function maskedDnsUrl(url: string): string {
  if (dnsKindForUrl(url) === "nextdns") {
    const parts = url.split("/").filter(Boolean);
    const id = parts.pop() || "";
    const host = parts.pop() || "dns.nextdns.io";
    const tail = id.length > 4 ? id.slice(-4) : id;
    return `${host}/••••${tail}`;
  }
  try {
    const parsed = new URL(url.replace(/^[a-z]+:\/\//i, "https://"));
    return parsed.host;
  } catch {
    return url;
  }
}

export function readDnsRefs(settings: { dns_refs?: unknown } | null | undefined): DnsRefs | null {
  const raw = settings?.dns_refs as Record<string, unknown> | undefined;
  if (!raw || typeof raw !== "object") return null;
  const ids = (value: unknown): string[] =>
    Array.isArray(value)
      ? value.filter((v): v is string => typeof v === "string" && v.trim().length > 0).map((v) => v.trim())
      : [];
  return {
    teacher_ids: ids(raw.teacher_ids),
    disabled_teacher_ids: ids(raw.disabled_teacher_ids),
    allow_resolver_ids: ids(raw.allow_resolver_ids),
    upstream_id: typeof raw.upstream_id === "string" && raw.upstream_id.trim() ? raw.upstream_id.trim() : undefined
  };
}
