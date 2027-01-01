/** Ordinary resolver used after a learned/manual ALLOW and for NXDOMAIN comparison. */
export const GOOGLE_DOH_RESOLVER_URL = "https://dns.google/dns-query";

/**
 * What happens when DNS filtering has no answer for an unknown domain:
 * BLOCK = answer with a local block, FAIL = return SERVFAIL,
 * DEFAULT = follow the profile default policy ("on no match").
 * Existing profiles keep BLOCK; DEFAULT is opt-in only.
 */
export const DOMAIN_DECISION_UNKNOWN_POLICIES = ["BLOCK", "FAIL", "DEFAULT"] as const;
export type DomainDecisionUnknownPolicy = (typeof DOMAIN_DECISION_UNKNOWN_POLICIES)[number];

export const DEFAULT_UNKNOWN_POLICY: DomainDecisionUnknownPolicy = "BLOCK";
