-- Log the same handling split used by statistics: asked NextDNS or handled locally.
-- nextdns_url is the upstream URL visited by this query, when one was visited.

ALTER TABLE logs ADD COLUMN decision_source TEXT;
ALTER TABLE logs ADD COLUMN nextdns_url TEXT;
