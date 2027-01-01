-- Durable NextDNS failover, health, job coordination, and Telegram outbox.
-- Endpoint URLs stay in profile settings. These tables store names, fingerprints, and status only.

CREATE TABLE IF NOT EXISTS nextdns_endpoint_health (
    profile_id TEXT NOT NULL,
    endpoint_id TEXT NOT NULL,
    classifier_fp TEXT NOT NULL,
    status TEXT NOT NULL,
    last_check_at INTEGER,
    last_success_at INTEGER,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    consecutive_successes INTEGER NOT NULL DEFAULT 0,
    last_reason TEXT,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (profile_id, endpoint_id),
    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS nextdns_failover_state (
    profile_id TEXT PRIMARY KEY,
    active_endpoint_id TEXT,
    previous_endpoint_id TEXT,
    switched_at INTEGER,
    recovery_successes INTEGER NOT NULL DEFAULT 0,
    last_reason TEXT,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS nextdns_job_locks (
    lock_key TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS nextdns_telegram_secrets (
    profile_id TEXT PRIMARY KEY,
    bot_token TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS nextdns_telegram_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    message TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    last_error TEXT,
    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_nextdns_telegram_outbox_dedup
    ON nextdns_telegram_outbox(profile_id, dedup_key);

CREATE TABLE IF NOT EXISTS nextdns_alert_dedup (
    profile_id TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    sent_at INTEGER NOT NULL,
    PRIMARY KEY (profile_id, dedup_key),
    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);
