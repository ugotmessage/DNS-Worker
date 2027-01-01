-- Account-level DNS registry. Built-in presets stay in code (read-only);
-- only user-owned DNS entries live here. Profiles reference entries by id
-- (settings.dns_refs) and keep legacy URL fields materialized for rollback.

CREATE TABLE IF NOT EXISTS dns_registry (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    kind TEXT NOT NULL,
    account_group TEXT NOT NULL DEFAULT 'default',
    enabled INTEGER NOT NULL DEFAULT 1,
    health_status TEXT NOT NULL DEFAULT 'unknown',
    last_check_at INTEGER,
    last_success_at INTEGER,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    consecutive_successes INTEGER NOT NULL DEFAULT 0,
    last_reason TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(owner_id, normalized_url),
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dns_registry_owner
    ON dns_registry(owner_id);

-- Per account-group policy that used to live inside each profile:
-- NextDNS filtering health-check domains/intervals and the monthly
-- query budget. One row per (owner, account_group).
CREATE TABLE IF NOT EXISTS dns_registry_groups (
    owner_id TEXT NOT NULL,
    account_group TEXT NOT NULL,
    health_block_domain TEXT,
    health_allow_domain TEXT,
    primary_interval_sec INTEGER NOT NULL DEFAULT 900,
    backup_interval_sec INTEGER NOT NULL DEFAULT 3600,
    monthly_budget INTEGER,
    auto_failover_on_threshold INTEGER NOT NULL DEFAULT 0,
    designated_backup_id TEXT,
    alert_threshold REAL NOT NULL DEFAULT 0.8,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (owner_id, account_group),
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);

-- Owner-level Telegram notification settings (was per profile).
CREATE TABLE IF NOT EXISTS dns_registry_telegram (
    owner_id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    chat_id TEXT NOT NULL DEFAULT '',
    bot_token TEXT,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);
