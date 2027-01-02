import { Context, DNSQuery, ProfileSettings, ResolutionResult } from "../types";
import { createServFail } from "../utils/dns";
import { resolveLiveDomainDecision } from "../lib/domainDecisions/engine";
import { GOOGLE_DOH_RESOLVER_URL } from "../lib/domainDecisions/constants";
import { CLOUDFLARE_DOH_URL } from "../lib/dnsRegistry/core";
import { isNextDnsUrl } from "../lib/nextdnsQuota";
import { pipelineResolver } from "./resolver";

type AllowResolver = typeof pipelineResolver.resolve;
let allowResolverForTests: AllowResolver | null = null;

export function setDomainDecisionAllowResolverForTests(resolver: AllowResolver | null): void {
  allowResolverForTests = resolver;
}

export async function applyDomainDecisions(
  request: Request,
  query: DNSQuery,
  context: Context,
  settings: ProfileSettings,
  track: (name: string) => void
): Promise<ResolutionResult | null> {
  let decision;
  try {
    decision = await resolveLiveDomainDecision({
      db: context.env.DB,
      profileId: context.profileId,
      settings,
      domain: query.name,
      context
    });
  } catch {
    track("domain_decision");
    return {
      answer: createServFail(query.raw),
      ttl: 0,
      action: "FAIL",
      reason: "Domain decision unavailable",
      latency: Date.now() - context.startTime
    };
  }

  if (!decision) return null;
  track("domain_decision");

  // "No answer" paths (unknown_policy/unavailable) are distinct from a
  // real filtering verdict; log them as such so a no-answer allow is
  // never mistaken for DNS filtering saying allow. Legacy "DEFAULT"
  // reads as ALLOW (see normalizeUnknownPolicy).
  const noAnswer = decision.path === "unknown_policy" || decision.path === "unavailable";
  const rawUnknown = settings.domain_decisions?.unknown_policy as string | undefined;
  const viaNoAnswerAllow = noAnswer && (rawUnknown === "ALLOW" || rawUnknown === "DEFAULT");

  if (decision.action === "BLOCK") {
    // Carry the decision path in the reason so logs/statistics can tell a
    // learned verdict from a live DNS-filtering answer (see lib/logSource).
    const blockReason =
      decision.path === "learned_block"
        ? "Domain Decision: Learned"
        : decision.path === "manual_override"
          ? "Domain Decision: Manual Override"
          : decision.path === "classifier_block"
            ? "Domain Decision: DNS Filtering"
            : decision.path === "unknown_policy" || decision.path === "unavailable"
              ? "Domain Decision: No Answer"
              : "Domain Decision";
    return pipelineResolver.block(
      request,
      query,
      context,
      settings,
      "BLOCK",
      blockReason,
      undefined,
      undefined,
      track
    );
  }

  if (decision.action === "FAIL") {
    return {
      answer: createServFail(query.raw),
      ttl: 0,
      action: "FAIL",
      reason: "Domain decision unavailable",
      latency: Date.now() - context.startTime
    };
  }

  // A no-answer allow must not be cached: a cached answer would be
  // served before DNS filtering is asked again, bypassing it for the TTL.
  const allowReason = viaNoAnswerAllow
    ? "DNS filtering no answer; allow"
    : decision.path === "learned_allow"
      ? "Domain Decision Allow: Learned"
      : decision.path === "manual_override"
        ? "Domain Decision Allow: Manual Override"
        : decision.path === "classifier_allow"
          ? "Domain Decision Allow: DNS Filtering"
          : undefined;
  return resolveAllowWithFailover(request, query, context, settings, track, {
    skipCache: viaNoAnswerAllow,
    reason: allowReason
  });
}

/** Total time budget shared by all allow-resolver attempts. */
export const ALLOW_RESOLVER_DEADLINE_MS = 6000;

/**
 * Ordered allow-resolver candidates for a profile: materialized registry
 * references when present, otherwise the historical default
 * Google -> Cloudflare. NextDNS entries are filtered out defensively so a
 * stale/hand-edited settings blob can never double-count teacher quota.
 */
export function allowResolverCandidates(settings: ProfileSettings): string[] {
  const configured = (settings.allow_resolvers || []).filter(
    (url) => typeof url === "string" && url.trim() && !isNextDnsUrl(url)
  );
  const candidates = configured.length ? configured : [GOOGLE_DOH_RESOLVER_URL, CLOUDFLARE_DOH_URL];
  return [...new Set(candidates)];
}

function isResolverFailure(result: ResolutionResult): boolean {
  if (result.action === "FAIL") return true;
  if (!result.answer || result.answer.length < 12) return true;
  const rcode = result.answer[3] & 0x0f;
  // SERVFAIL (2) fails over; NXDOMAIN (3) and other rcodes are real answers.
  return rcode === 2;
}

export async function resolveAllowWithFailover(
  request: Request,
  query: DNSQuery,
  context: Context,
  settings: ProfileSettings,
  track: (name: string) => void,
  opts?: { skipCache?: boolean; reason?: string }
): Promise<ResolutionResult> {
  const resolveAllow = allowResolverForTests || pipelineResolver.resolve.bind(pipelineResolver);
  const candidates = allowResolverCandidates(settings);
  const deadline = Date.now() + ALLOW_RESOLVER_DEADLINE_MS;
  let last: ResolutionResult | null = null;
  for (let i = 0; i < candidates.length; i++) {
    const remaining = deadline - Date.now();
    if (remaining <= 0 && last) break;
    const isLast = i === candidates.length - 1;
    // Reserve time for the backup: the primary may not eat the whole budget.
    const timeoutMs = Math.max(250, Math.min(isLast ? 5000 : 4000, remaining));
    const resolverSettings: ProfileSettings = { ...settings, upstream: [candidates[i]] };
    const result = await resolveAllow(
      request,
      query,
      context,
      resolverSettings,
      "PASS",
      opts?.reason
        ? (i === 0 ? opts.reason : `${opts.reason} (backup resolver)`)
        : (i === 0 ? "Domain Decision Allow" : "Domain Decision Allow (backup resolver)"),
      track,
      { timeoutMs, suppressFailureLog: !isLast, cacheResult: !opts?.skipCache }
    );
    last = result;
    if (!isResolverFailure(result) || isLast) return result;
    track("allow_resolver_failover");
  }
  return last as ResolutionResult;
}
