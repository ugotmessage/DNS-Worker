-- Actual NextDNS upstream visits. One row is one request to that upstream URL.
-- Used to count visits inside the selected statistics range.

CREATE TABLE IF NOT EXISTS nextdns_upstream_visits (
    profile_id TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    id INTEGER NOT NULL,
    upstream_url TEXT NOT NULL,
    PRIMARY KEY (profile_id, timestamp, id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_nextdns_visits_profile_time
    ON nextdns_upstream_visits(profile_id, timestamp);

CREATE INDEX IF NOT EXISTS idx_nextdns_visits_profile_url_time
    ON nextdns_upstream_visits(profile_id, upstream_url, timestamp);
