-- Grandfather existing bound Access Point tokens that are still 5-12 alphanumeric
-- characters. New Access Points continue to receive 26-character tokens.
--
-- Eligibility is a one-time snapshot of live AP/token/profile/owner identity.
-- A seal row prevents later reruns from admitting newly created, rebound, or
-- mutated records. Auth must JOIN this snapshot to the live tables on every query.

CREATE TABLE IF NOT EXISTS legacy_bound_ap_tokens (
    access_point_id TEXT PRIMARY KEY,
    token TEXT NOT NULL UNIQUE,
    profile_id TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    ap_updated_at INTEGER NOT NULL,
    snapshot_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS legacy_bound_ap_token_seal (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    sealed_at INTEGER NOT NULL,
    row_count INTEGER NOT NULL
);

INSERT INTO legacy_bound_ap_tokens (
    access_point_id,
    token,
    profile_id,
    owner_id,
    ap_updated_at,
    snapshot_at
)
SELECT
    ap.id,
    ap.token,
    ap.profile_id,
    ap.owner_id,
    ap.updated_at,
    CAST(strftime('%s', 'now') AS INTEGER)
FROM access_points ap
INNER JOIN profiles p ON p.id = ap.profile_id AND p.owner_id = ap.owner_id
INNER JOIN users u ON u.id = ap.owner_id
WHERE NOT EXISTS (
    SELECT 1 FROM legacy_bound_ap_token_seal WHERE id = 1
)
  AND ap.profile_id IS NOT NULL
  AND length(ap.token) BETWEEN 5 AND 12
  AND ap.token NOT GLOB '*[^A-Za-z0-9]*';

INSERT INTO legacy_bound_ap_token_seal (id, sealed_at, row_count)
SELECT
    1,
    CAST(strftime('%s', 'now') AS INTEGER),
    (SELECT COUNT(*) FROM legacy_bound_ap_tokens)
WHERE NOT EXISTS (
    SELECT 1 FROM legacy_bound_ap_token_seal WHERE id = 1
);

-- Identity changes revoke permanently; metadata-only edits preserve device URLs.
CREATE TRIGGER IF NOT EXISTS legacy_ap_identity_revoked
AFTER UPDATE OF token, profile_id, owner_id ON access_points
WHEN OLD.token IS NOT NEW.token OR OLD.profile_id IS NOT NEW.profile_id OR OLD.owner_id IS NOT NEW.owner_id
BEGIN
 DELETE FROM legacy_bound_ap_tokens WHERE access_point_id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS legacy_ap_deleted
AFTER DELETE ON access_points
BEGIN
 DELETE FROM legacy_bound_ap_tokens WHERE access_point_id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS legacy_profile_owner_revoked
AFTER UPDATE OF owner_id ON profiles
WHEN OLD.owner_id IS NOT NEW.owner_id
BEGIN
 DELETE FROM legacy_bound_ap_tokens WHERE profile_id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS legacy_profile_deleted
AFTER DELETE ON profiles
BEGIN
 DELETE FROM legacy_bound_ap_tokens WHERE profile_id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS legacy_owner_deleted
AFTER DELETE ON users
BEGIN
 DELETE FROM legacy_bound_ap_tokens WHERE owner_id = OLD.id;
END;
