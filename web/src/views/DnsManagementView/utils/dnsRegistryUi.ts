import type { DnsRegistryEntryView, DnsRegistryView } from "../../../services/dnsRegistry";
import type { DnsRefs, ProfileSettings } from "../../SettingsView/types";

export const DEFAULT_ALLOW_RESOLVER_IDS = ["builtin:google-doh", "builtin:cloudflare-doh"];

export function allRegistryEntries(registry: DnsRegistryView | null): DnsRegistryEntryView[] {
  return [...(registry?.entries || []), ...(registry?.builtins || [])];
}

export function entryName(registry: DnsRegistryView | null, id: string | undefined): string {
  if (!id) return "—";
  return allRegistryEntries(registry).find((entry) => entry.id === id)?.name || id;
}

export function refsOf(settings: ProfileSettings): DnsRefs {
  return settings.dns_refs || {
    teacher_ids: [],
    disabled_teacher_ids: [],
    allow_resolver_ids: [...DEFAULT_ALLOW_RESOLVER_IDS]
  };
}

export function selectableAllowResolvers(registry: DnsRegistryView | null): DnsRegistryEntryView[] {
  return allRegistryEntries(registry).filter((entry) => entry.kind !== "nextdns");
}

export function selectableTeachers(
  registry: DnsRegistryView | null,
  refs: DnsRefs
): DnsRegistryEntryView[] {
  return (registry?.entries || []).filter(
    (entry) => entry.kind === "nextdns" && !refs.teacher_ids.includes(entry.id)
  );
}

/** Selectable per-entry check intervals (seconds); 0 = no periodic check. */
export const CHECK_INTERVAL_OPTIONS_SEC = [300, 900, 1800, 3600, 10800, 0] as const;

export type ConnectivityStatus = "ok" | "down" | "not_checked" | "disabled";
export type FilteringStatus =
  | "verified"
  | "unverified_no_domains"
  | "unverified_not_checked"
  | "unverified_down"
  | "unverified_stale"
  | "failed"
  | "not_applicable"
  | "disabled";

type StatusEntry = Pick<
  DnsRegistryEntryView,
  "kind" | "enabled" | "health_status" | "last_check_at" | "health_block_domain" | "health_allow_domain"
  | "filter_check_source"
>;

/**
 * Connectivity and filtering capability are two separate facts and are
 * always displayed separately: an entry can be reachable while its
 * filtering has never been verified (no test domains configured).
 */
export function connectivityStatus(entry: StatusEntry): ConnectivityStatus {
  if (!entry.enabled) return "disabled";
  if (!entry.last_check_at || entry.health_status === "unknown") return "not_checked";
  if (entry.health_status === "unavailable") return "down";
  return "ok";
}

export function filteringStatus(entry: StatusEntry): FilteringStatus {
  if (entry.kind !== "nextdns") return "not_applicable";
  if (!entry.enabled) return "disabled";
  switch (entry.health_status) {
    case "healthy": return "verified";
    case "filter_failed": return "failed";
    case "unavailable": return "unverified_down";
    case "reachable":
      // The last round had no test domains at all (nothing manual, no
      // learned verdicts yet), so it verified connectivity only. If
      // domains exist now, the next round verifies filtering too.
      return entry.health_block_domain || entry.filter_check_source
        ? "unverified_stale"
        : "unverified_no_domains";
    default:
      return entry.health_block_domain || entry.filter_check_source
        ? "unverified_not_checked"
        : "unverified_no_domains";
  }
}

/** i18n key explaining the raw last_reason in plain words (never show the enum). */
export function lastReasonKey(reason: string | null | undefined): string | null {
  switch (reason) {
    case null:
    case undefined:
    case "": return null;
    case "ok": return "dnsManagement.reasonOk";
    case "filtering_unverified": return "dnsManagement.reasonFilteringUnverified";
    case "expected_block_allowed": return "dnsManagement.reasonExpectedBlockAllowed";
    case "expected_allow_blocked": return "dnsManagement.reasonExpectedAllowBlocked";
    case "timeout": return "dnsManagement.reasonTimeout";
    case "unexpected_health_result": return "dnsManagement.reasonUnexpected";
    case "disabled": return "dnsManagement.reasonDisabled";
    default: return "dnsManagement.reasonGeneric";
  }
}
