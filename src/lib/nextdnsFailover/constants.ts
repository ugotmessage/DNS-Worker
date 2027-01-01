export const NEXTDNS_PINNED_HOSTS = ["dns.nextdns.io"] as const;
export const NEXTDNS_PINNED_HOST_SUFFIX = ".dns.nextdns.io";
export const TELEGRAM_PINNED_HOST = "api.telegram.org";

export const DEFAULT_PRIMARY_HEALTH_INTERVAL_SEC = 900;
export const DEFAULT_BACKUP_HEALTH_INTERVAL_SEC = 3600;
export const MIN_HEALTH_INTERVAL_SEC = 60;
export const MAX_HEALTH_INTERVAL_SEC = 86400;

export const HEALTH_TIMEOUT_FAIL_THRESHOLD = 2;
export const PRIMARY_RECOVERY_SUCCESS_THRESHOLD = 2;
export const CLASSIFY_FAILOVER_DEADLINE_MS = 2500;
export const HEALTH_CHECK_DEADLINE_MS = 8000;
export const JOB_LOCK_TTL_SEC = 120;

export const TELEGRAM_MAX_ATTEMPTS = 3;
export const TELEGRAM_RETRY_BASE_SEC = 30;
export const TELEGRAM_MAX_MESSAGE_LEN = 500;

export const NEXTDNS_HEALTH_STATUSES = [
  "unknown",
  "healthy",
  "unavailable",
  "filter_failed",
  "disabled"
] as const;

export type NextDnsHealthStatus = (typeof NEXTDNS_HEALTH_STATUSES)[number];
