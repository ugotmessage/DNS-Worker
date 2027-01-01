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
