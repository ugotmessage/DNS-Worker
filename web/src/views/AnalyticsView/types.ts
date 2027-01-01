export interface NextDnsQuotaView {
  tracked: boolean;
  month: string;
  used: number;
  limit: number;
  remaining: number;
  guard_active: boolean;
}

export interface DecisionSideView {
  pass: number;
  block: number;
  redirect: number;
  fail: number;
}

export interface DecisionBreakdownView {
  nextdns: DecisionSideView;
  local: DecisionSideView;
  recorded_since: number | null;
}

export interface AnalyticsData {
  summary: { action: string; count: number }[];
  trend: { timestamp: number; action: string; count: number }[];
  top_allowed: { domain: string; count: number }[];
  top_blocked: { domain: string; count: number }[];
  clients: { client_ip: string; geo_country: string; count: number }[];
  destinations: { country_code: string; country: string; count: number }[];
  nextdns_quota?: NextDnsQuotaView;
  nextdns_urls?: {
    month: string;
    limit: number;
    recorded_since: number | null;
    urls: {
      upstream_url: string;
      source_name?: string;
      range_visits: number;
      month_visits: number;
      limit: number;
      remaining: number;
    }[];
  };
  decision_breakdown?: DecisionBreakdownView;
}

export type TimeRange = "10m" | "1h" | "24h" | "7d" | "30d" | "custom";
