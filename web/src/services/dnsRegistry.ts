import { ApiError } from "./auth";

export interface DnsRegistryReference {
  profile_id: string;
  profile_name: string;
  roles: string[];
  teacher_order?: number | null;
}

export interface DnsRegistryEntryView {
  id: string;
  name: string;
  url?: string;
  masked_url: string;
  kind: "nextdns" | "doh" | "dot" | "classic";
  account_group: string;
  enabled: boolean;
  builtin: boolean;
  health_status: string;
  last_check_at: number | null;
  last_success_at: number | null;
  last_reason: string | null;
  /** Explicit per-entry interval; null inherits the account-group default. */
  check_interval_sec: number | null;
  /** Interval the scheduler actually uses; null for built-ins, 0 = no periodic check. */
  effective_check_interval_sec: number | null;
  health_block_domain: string | null;
  health_allow_domain: string | null;
  /** How filtering was last verified, and the exact domains probed. */
  filter_check_source: "manual" | "auto" | null;
  filter_check_block_domain: string | null;
  filter_check_allow_domain: string | null;
  filter_check_last_probed: "block" | "both" | null;
  usage_month: number;
  references: DnsRegistryReference[];
  reference_count: number;
}

export interface DnsRegistryGroupView {
  owner_id: string;
  account_group: string;
  health_block_domain: string | null;
  health_allow_domain: string | null;
  primary_interval_sec: number;
  backup_interval_sec: number;
  monthly_budget: number | null;
  auto_failover_on_threshold: boolean;
  designated_backup_id: string | null;
  alert_threshold: number;
  usage_month: number;
}

export interface DnsRegistryView {
  entries: DnsRegistryEntryView[];
  builtins: DnsRegistryEntryView[];
  groups: DnsRegistryGroupView[];
  telegram: { enabled: boolean; chat_id: string; token_configured: boolean };
  /** The account's one shared auto-picked filtering test question. */
  shared_filter_check?: { block_domain: string; allow_domain: string | null } | null;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) }
  });
  if (!res.ok) {
    const text = await res.text();
    let message = text;
    try {
      const parsed = JSON.parse(text) as { error?: string; references?: DnsRegistryReference[] };
      if (parsed.error) message = parsed.error;
      if (parsed.references?.length) {
        message = `${message}: ${parsed.references.map((r) => r.profile_name).join(", ")}`;
      }
    } catch { /* keep raw text */ }
    throw new ApiError(res.status, message);
  }
  return res.json() as Promise<T>;
}

export function getDnsRegistry(): Promise<DnsRegistryView> {
  return request("/api/account/dns-registry");
}

export function addDnsEntry(input: { url: string; name?: string; account_group?: string }) {
  return request<{ entry: DnsRegistryEntryView; existed: boolean }>("/api/account/dns-registry", {
    method: "POST",
    body: JSON.stringify(input)
  });
}

export function updateDnsEntry(id: string, fields: {
  name?: string;
  account_group?: string;
  enabled?: boolean;
  check_interval_sec?: number | null;
  url?: string;
  health_block_domain?: string;
  health_allow_domain?: string;
}) {
  return request<{ entry: DnsRegistryEntryView }>(`/api/account/dns-registry/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: JSON.stringify(fields)
  });
}

export function deleteDnsEntry(id: string) {
  return request<{ success: boolean }>(`/api/account/dns-registry/${encodeURIComponent(id)}`, {
    method: "DELETE"
  });
}

export function checkDnsEntry(id: string) {
  return request<{ entry: DnsRegistryEntryView }>(`/api/account/dns-registry/${encodeURIComponent(id)}/check`, {
    method: "POST",
    body: "{}"
  });
}

export function updateDnsGroup(group: string, body: {
  health?: {
    expected_block_domain: string;
    expected_allow_domain?: string;
    primary_interval_sec: number;
    backup_interval_sec: number;
  } | null;
  quota?: {
    monthly_budget?: number;
    auto_failover_on_threshold: boolean;
    designated_backup_id?: string;
    alert_threshold: number;
  };
}) {
  return request<{ success: boolean }>(`/api/account/dns-registry/groups/${encodeURIComponent(group)}`, {
    method: "PUT",
    body: JSON.stringify(body)
  });
}

export function updateDnsTelegram(body: { enabled: boolean; chat_id: string; bot_token?: string }) {
  return request<{ success: boolean; telegram: DnsRegistryView["telegram"] }>("/api/account/dns-registry/telegram", {
    method: "PUT",
    body: JSON.stringify(body)
  });
}

export function testDnsTelegram() {
  return request<{ success: boolean }>("/api/account/dns-registry/telegram-test", {
    method: "POST",
    body: "{}"
  });
}
