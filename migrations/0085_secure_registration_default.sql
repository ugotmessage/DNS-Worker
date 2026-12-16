-- Security upgrade: close self-registration for fresh and migrated deployments.
-- The nominated signed Cloudflare Access identity can still bootstrap the first admin.
-- Administrators may explicitly re-enable registration after reviewing their Access policy.
INSERT INTO system_settings (key, value, updated_at)
VALUES ('registration_enabled', 'false', CAST(strftime('%s', 'now') AS INTEGER))
ON CONFLICT(key) DO UPDATE SET value = 'false', updated_at = excluded.updated_at;
