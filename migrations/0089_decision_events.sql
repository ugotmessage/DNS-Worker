-- Per-query handling split. Kept even when PASS query logs are skipped.
-- Stores source and outcome only; domain names stay in the existing log path.

CREATE TABLE IF NOT EXISTS decision_events (
    profile_id TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    id INTEGER NOT NULL,
    access_point_id TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL CHECK(source IN ('nextdns', 'local')),
    outcome TEXT NOT NULL CHECK(outcome IN ('PASS', 'BLOCK', 'REDIRECT', 'FAIL')),
    PRIMARY KEY (profile_id, timestamp, id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_decision_events_profile_time
    ON decision_events(profile_id, timestamp);
