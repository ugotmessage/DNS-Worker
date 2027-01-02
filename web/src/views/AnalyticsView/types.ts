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
  block_sources?: { category: string; count: number }[];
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
  filtering_estimate?: FilteringEstimateView;
}

export interface FilteringEstimateView {
  ratio: {
    total: number;
    asked: number;
    askedPct: number;
    unknown: number;
    legacy: number;
    localByCategory: { category: string; count: number }[];
  };
  usage: {
    used: number;
    limit: number;
    monthAvgDaily: number;
    last7AvgDaily: number;
    sampleDays: number;
    projected: number;
    projectedByMonthAvg: number;
    projectedByLast7: number;
    risk: "within" | "near" | "over" | "unknown";
    exhaustAt: number | null;
    month: string;
    limitSource: "budget" | "free_limit";
    urlCount: number;
    perUrl: {
      upstream_url: string;
      used: number;
      limit: number;
      monthAvgDaily: number;
      last7AvgDaily: number;
      sampleDays: number;
      projected: number;
      risk: "within" | "near" | "over" | "unknown";
      exhaustAt: number | null;
    }[];
  };
}

export type TimeRange = "10m" | "1h" | "24h" | "7d" | "30d" | "custom";
