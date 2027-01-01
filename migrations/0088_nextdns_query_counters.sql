-- Monthly NextDNS query counters. Stores a config fingerprint, never the classifier URL.

CREATE TABLE IF NOT EXISTS nextdns_query_counters (
    profile_id TEXT NOT NULL,
    config_fp TEXT NOT NULL,
    month_key TEXT NOT NULL,
    query_count INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (profile_id, config_fp, month_key),
    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);
