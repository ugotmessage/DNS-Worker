import { Context, DNSQuery, ProfileSettings, ResolutionResult } from "../types";
import { createServFail } from "../utils/dns";
import { resolveLiveDomainDecision } from "../lib/domainDecisions/engine";
import { GOOGLE_DOH_RESOLVER_URL } from "../lib/domainDecisions/constants";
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

  if (decision.action === "BLOCK") {
    return pipelineResolver.block(
      request,
      query,
      context,
      settings,
      "BLOCK",
      "Domain Decision",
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

  const resolverSettings: ProfileSettings = {
    ...settings,
    upstream: [GOOGLE_DOH_RESOLVER_URL]
  };
  const resolveAllow = allowResolverForTests || pipelineResolver.resolve.bind(pipelineResolver);
  return resolveAllow(
    request,
    query,
    context,
    resolverSettings,
    "PASS",
    "Domain Decision Allow",
    track
  );
}
