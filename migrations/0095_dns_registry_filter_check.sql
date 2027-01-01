-- Record how an entry's filtering capability was last verified, so the UI
-- can show the source and the exact domains used. source is 'manual'
-- (account-group test domains) or 'auto' (domains picked from learned
-- verdicts and pinned here so the check stays stable instead of hopping
-- to a new domain that would mask a filtering failure).

ALTER TABLE dns_registry ADD COLUMN filter_check_source TEXT;
ALTER TABLE dns_registry ADD COLUMN filter_check_block_domain TEXT;
ALTER TABLE dns_registry ADD COLUMN filter_check_allow_domain TEXT;
