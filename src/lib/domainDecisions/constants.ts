/** Ordinary resolver used after a learned/manual ALLOW and for NXDOMAIN comparison. */
export const GOOGLE_DOH_RESOLVER_URL = "https://dns.google/dns-query";

export const DOMAIN_DECISION_UNKNOWN_POLICIES = ["BLOCK", "FAIL"] as const;
export type DomainDecisionUnknownPolicy = (typeof DOMAIN_DECISION_UNKNOWN_POLICIES)[number];

export const DEFAULT_UNKNOWN_POLICY: DomainDecisionUnknownPolicy = "BLOCK";
