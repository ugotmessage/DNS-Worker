-- Additive domain decision tables. Persist hostname + verdict only; never IP answers.
-- Learned verdicts are namespaced by classifier configuration fingerprint.

CREATE TABLE IF NOT EXISTS domain_learned_verdicts (
    profile_id TEXT NOT NULL,
    classifier_fp TEXT NOT NULL,
    domain TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK(verdict IN ('BLOCK', 'ALLOW')),
    learned_at INTEGER NOT NULL,
    PRIMARY KEY (profile_id, classifier_fp, domain),
    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS domain_manual_overrides (
    profile_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK(verdict IN ('BLOCK', 'ALLOW')),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (profile_id, domain),
    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_domain_learned_profile_fp
    ON domain_learned_verdicts(profile_id, classifier_fp);
CREATE INDEX IF NOT EXISTS idx_domain_overrides_profile
    ON domain_manual_overrides(profile_id);
