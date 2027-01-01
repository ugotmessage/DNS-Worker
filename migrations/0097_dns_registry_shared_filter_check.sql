-- One shared auto-picked filtering test question per account.
--
-- Every DNS filtering entry of an account is a backup of the same
-- filtering policy, so they all verify against the same question:
-- one expected-block domain (and one expected-allow domain for
-- baseline/abnormal rounds), picked by the system from the account's
-- whole learned-verdict pool — not per entry, per profile, or per
-- classifier fingerprint. A backup entry that is rarely asked still
-- gets verified immediately, and an entry that does not block the
-- shared question is exactly the filtering inconsistency the check
-- exists to report.
--
-- The per-entry filter_check_* columns (0095/0096) stay as the record
-- of what each entry's last round actually probed.

CREATE TABLE IF NOT EXISTS dns_registry_filter_check (
    owner_id TEXT PRIMARY KEY,
    block_domain TEXT,
    allow_domain TEXT,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);
