-- Per-entry health-check interval for the DNS registry.
-- NULL means "inherit the legacy account-group interval" (primary/backup
-- for filtering entries, hourly for general DNS), so existing behaviour is
-- preserved until the user picks an interval for a specific entry.
-- 0 means no periodic check (manual "check now" still works).
-- The legacy group columns stay in place for rollback.

ALTER TABLE dns_registry ADD COLUMN check_interval_sec INTEGER;
