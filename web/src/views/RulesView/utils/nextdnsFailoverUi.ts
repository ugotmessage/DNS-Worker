const NEXTDNS_URL_RE = /^https:\/\/(?:[a-z0-9-]+\.)*dns\.nextdns\.io\/[A-Za-z0-9._~-]+$/i;
const HOSTNAME_RE =
  /^(?=.{1,253}$)(?!-)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.(?!-)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export interface FailoverEndpointDraft {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  order: number;
  account_group: string;
}

export interface FailoverDraft {
  endpoints: FailoverEndpointDraft[];
  expected_block_domain: string;
  expected_allow_domain: string;
  primary_interval_sec: number;
  backup_interval_sec: number;
  monthly_budget: string;
  auto_failover_on_threshold: boolean;
  designated_backup_id: string;
  telegram_enabled: boolean;
  telegram_chat_id: string;
}

export function validateFailoverDraft(draft: FailoverDraft): string | null {
  if (draft.endpoints.length > 8) return "too_many_endpoints";
  const ids = new Set<string>();
  const urls = new Set<string>();
  for (const endpoint of draft.endpoints) {
    if (!endpoint.name.trim()) return "invalid_endpoint_name";
    if (!NEXTDNS_URL_RE.test(endpoint.url.trim())) return "nextdns_host_required";
    if (ids.has(endpoint.id)) return "invalid_endpoint_id";
    if (urls.has(endpoint.url.trim())) return "duplicate_endpoint_url";
    ids.add(endpoint.id);
    urls.add(endpoint.url.trim());
  }
  const enabled = draft.endpoints.filter((row) => row.enabled);
  const healthFilled = Boolean(draft.expected_block_domain.trim() || draft.expected_allow_domain.trim());
  if (enabled.length > 1 || healthFilled) {
    const block = draft.expected_block_domain.trim().toLowerCase();
    const allow = draft.expected_allow_domain.trim().toLowerCase();
    if (!HOSTNAME_RE.test(block) || !HOSTNAME_RE.test(allow)) return "invalid_health_domains";
    if (block === allow) return "health_domains_must_differ";
    if (block.includes("/") || allow.includes("/") || block.includes(":") || allow.includes(":")) {
      return "invalid_health_domains";
    }
  }
  if (draft.primary_interval_sec < 60 || draft.backup_interval_sec < 60) return "invalid_health_interval";
  if (draft.auto_failover_on_threshold && !draft.designated_backup_id) return "designated_backup_required";
  if (draft.telegram_enabled && !/^-?\d{1,20}$/.test(draft.telegram_chat_id.trim())) return "invalid_telegram_chat_id";
  if (draft.monthly_budget.trim()) {
    const n = Number(draft.monthly_budget);
    if (!Number.isInteger(n) || n < 1) return "invalid_monthly_budget";
  }
  return null;
}

export function hostnameOnly(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) return "";
  try {
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
      return new URL(trimmed).hostname.toLowerCase();
    }
  } catch {
    return "";
  }
  return trimmed.split(/[/?#]/, 1)[0].replace(/\.$/, "").toLowerCase();
}
