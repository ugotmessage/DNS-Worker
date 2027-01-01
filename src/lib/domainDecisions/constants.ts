/** Ordinary resolver used after a learned/manual ALLOW and for NXDOMAIN comparison. */
export const GOOGLE_DOH_RESOLVER_URL = "https://dns.google/dns-query";

/**
 * What happens when DNS filtering has no answer for an unknown domain:
 * BLOCK = answer with a local block, FAIL = return SERVFAIL,
 * ALLOW = resolve normally via the allow resolvers. This is the
 * filtering stage's own choice; it does not follow the profile's
 * "on no match" default policy. Existing profiles keep BLOCK;
 * ALLOW is opt-in only. The short-lived legacy value "DEFAULT"
 * (follow default policy) is read as ALLOW for compatibility.
 */
export const DOMAIN_DECISION_UNKNOWN_POLICIES = ["BLOCK", "FAIL", "ALLOW"] as const;
export type DomainDecisionUnknownPolicy = (typeof DOMAIN_DECISION_UNKNOWN_POLICIES)[number];

export const DEFAULT_UNKNOWN_POLICY: DomainDecisionUnknownPolicy = "BLOCK";
