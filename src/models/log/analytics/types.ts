/**
 * Summary count for a specific DNS action (PASS, BLOCK, REDIRECT, FAIL).
 */
export interface ActionCountResult {
  action: string;
  count: number;
}

/**
 * Data point in a time-series query aggregated by time bucket.
 */
export interface TimeSeriesTrendPoint {
  timestamp: number;
  action: string;
  count: number;
}

/**
 * Frequency count for a specific queried domain.
 */
export interface DomainCountResult {
  domain: string;
  count: number;
}

/**
 * Frequency count and geo information for a querying client IP.
 */
export interface ClientCountResult {
  client_ip: string;
  geo_country: string | null;
  count: number;
}

/**
 * Resolution query count aggregated by destination country.
 */
export interface DestinationCountResult {
  country_code: string;
  country: string;
  count: number;
}

/**
 * Query count aggregated by destination/upstream ISP name.
 */
export interface ISPCountResult {
  name: string;
  count: number;
}

/**
 * Comprehensive dashboard analytics dataset assembled from all sub-queries.
 */
export interface NextDnsQuotaResult {
  tracked: boolean;
  month: string;
  used: number;
  limit: number;
  remaining: number;
  guard_active: boolean;
}

/**
 * Blocked/redirected query count split by source category (see lib/logSource).
 * Computed from raw logs, so it is bounded by log retention.
 */
export interface BlockSourceResult {
  category: string;
  count: number;
}

export interface DashboardAnalyticsResult {
  summary: ActionCountResult[];
  trend: TimeSeriesTrendPoint[];
  top_allowed: DomainCountResult[];
  top_blocked: DomainCountResult[];
  block_sources?: BlockSourceResult[];
  clients: ClientCountResult[];
  destinations: DestinationCountResult[];
  nextdns_quota?: NextDnsQuotaResult;
  nextdns_urls?: {
    month: string;
    limit: number;
    recorded_since: number | null;
    urls: {
      upstream_url: string;
      range_visits: number;
      month_visits: number;
      limit: number;
      remaining: number;
    }[];
  };
  decision_breakdown?: {
    nextdns: { pass: number; block: number; redirect: number; fail: number };
    local: { pass: number; block: number; redirect: number; fail: number };
    recorded_since: number | null;
  };
}
