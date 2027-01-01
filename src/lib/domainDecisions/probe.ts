import { buildDNSQuery } from "../../utils/dns";
import { isSafeUrl } from "../../utils/validator";
import { fetchFromUpstream, resolveUpstreamEndpoint } from "../../pipeline/resolver/transport";
import { isNextDnsUrl, recordNextDnsQuery, type NextDnsQuotaScope } from "../nextdnsQuota";
import { markAskedNextDns } from "../decisionStats";
import type { Context } from "../../types";
import { DnsObservation, emptyObservation, observeDnsPacket } from "./observe";

export type DomainDecisionProbe = (
  url: string,
  domain: string,
  type: string
) => Promise<DnsObservation>;

let probeOverride: DomainDecisionProbe | null = null;
let classifierCallCount = 0;

export function setDomainDecisionProbeForTests(probe: DomainDecisionProbe | null): void {
  probeOverride = probe;
}

export function resetDomainDecisionProbeCounters(): void {
  classifierCallCount = 0;
}

export function getDomainDecisionClassifierCallCount(): number {
  return classifierCallCount;
}

export function noteClassifierCall(): void {
  classifierCallCount += 1;
}

/**
 * Query a DoH classifier or ordinary resolver through the existing safe transport.
 * Never logs or returns the target URL.
 */
export async function probeDnsEndpoint(
  url: string,
  domain: string,
  type: string,
  quota?: NextDnsQuotaScope,
  context?: Context
): Promise<DnsObservation> {
  if (isNextDnsUrl(url)) markAskedNextDns(context, url);
  if (probeOverride) {
    return probeOverride(url, domain, type);
  }
  if (!isSafeUrl(url)) {
    return emptyObservation(true);
  }
  try {
    const endpoint = resolveUpstreamEndpoint(url);
    const query = buildDNSQuery(domain, type);
    if (quota && isNextDnsUrl(url)) {
      await recordNextDnsQuery(quota.db, quota.profileId, url);
    }
    const result = await fetchFromUpstream(endpoint, query);
    return observeDnsPacket(result.answer);
  } catch {
    return emptyObservation(true);
  }
}
