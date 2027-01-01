import { Env, User, ExecutionContext, Profile, ProfileSettings, Rule } from "../../types";
import { ProfileModel } from "../../models/profile";
import { rebuildRefsFromLegacy } from "../../lib/dnsRegistry/sync";
import { RuleModel } from "../../models/rule";
import { DomainDecisionModel } from "../../models/domainDecision";
import { pipeline } from "../../pipeline";
import { previewDomainDecision } from "../../lib/domainDecisions/engine";
import { normalizeDecisionHostname } from "../../lib/domainDecisions/normalize";
import { fingerprintClassifierConfig } from "../../lib/domainDecisions/fingerprint";
import {
  readDomainDecisionSettings
} from "../../lib/domainDecisions/settings";
import { invalidateLearnedForSettings, sanitizePersistedDomainDecisions } from "../../lib/nextdnsFailover/persist";
import { resolvedEndpoints } from "../../lib/nextdnsFailover/settings";

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

function parseSettings(profile: Profile): ProfileSettings | null {
  try {
    return JSON.parse(profile.settings) as ProfileSettings;
  } catch {
    return null;
  }
}

async function loadRules(env: Env, profileId: string): Promise<Rule[]> {
  return new RuleModel(env.DB).getRules(profileId);
}

/**
 * RBAC is enforced by the profiles router before this handler.
 * Responses never include profile identifiers, tokens, or classifier URLs
 * except the owner configuration payload needed to edit settings.
 */
export async function handleProfileDomainDecisionsRequest(
  request: Request,
  env: Env,
  _user: User,
  profile: Profile,
  pathParts: string[],
  ctx: ExecutionContext
): Promise<Response> {
  const profileId = profile.id;
  const settings = parseSettings(profile);
  if (!settings) {
    return json({ error: "profile_settings_unavailable" }, 503);
  }

  const action = pathParts[4];
  const model = new DomainDecisionModel(env.DB);
  const feature = readDomainDecisionSettings(settings);

  if (!action && request.method === "GET") {
    try {
      const sourceUrls = [...new Set([
        ...resolvedEndpoints(settings).map((endpoint) => endpoint.url),
        ...(feature.classifier_url ? [feature.classifier_url] : [])
      ])];
      const fps = await Promise.all(sourceUrls.map((url) => fingerprintClassifierConfig(url)));
      const [overrides, learned, learnedTotal] = await Promise.all([
        model.listOverrides(profileId),
        model.listRecentLearned(profileId, fps, 20),
        model.countLearned(profileId, fps)
      ]);
      return json({
        enabled: feature.enabled,
        learning_enabled: feature.learning_enabled,
        unknown_policy: feature.unknown_policy,
        classifier_configured: Boolean(feature.classifier_url),
        classifier_url: feature.classifier_url || "",
        overrides: overrides.map((row) => ({ domain: row.domain, verdict: row.verdict, updated_at: row.updated_at })),
        // Recent 20 only; learned_total is the real distinct-domain count.
        learned: learned.map((row) => ({ domain: row.domain, verdict: row.verdict, learned_at: row.learned_at })),
        learned_total: learnedTotal
      });
    } catch {
      return json({ error: "authorization_store_unavailable" }, 503);
    }
  }

  if (!action && request.method === "PATCH") {
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return json({ error: "invalid_json" }, 400);
    }
    const sanitized = sanitizePersistedDomainDecisions(body, settings.domain_decisions);
    if (!sanitized.ok) {
      return json({ error: sanitized.error }, 400);
    }
    const nextSettings: ProfileSettings = {
      ...settings,
      domain_decisions: sanitized.value
    };
    try {
      await new ProfileModel(env.DB).updateSettings(profileId, nextSettings);
      await rebuildRefsFromLegacy(env.DB, profile, env).catch(() => {});
      await invalidateLearnedForSettings(model, profileId, nextSettings);
    } catch {
      return json({ error: "authorization_store_unavailable" }, 503);
    }
    ctx.waitUntil(pipeline.clearCache(profileId, false, env));
    return json({ success: true });
  }

  if (action === "test" && request.method === "POST") {
    let body: { input?: unknown };
    try {
      body = (await request.json()) as { input?: unknown };
    } catch {
      return json({ error: "invalid_json" }, 400);
    }
    try {
      const rules = await loadRules(env, profileId);
      const preview = await previewDomainDecision({
        db: env.DB,
        profileId,
        settings,
        rules,
        input: body?.input,
        probeClassifier: true
      });
      if ("error" in preview) {
        const status = preview.error === "authorization_store_unavailable" ? 503 : 400;
        return json({ error: preview.error }, status);
      }
      // Observational only: never persist learned verdicts or manual overrides.
      return json(preview);
    } catch {
      return json({ error: "authorization_store_unavailable" }, 503);
    }
  }

  if (action === "override" && request.method === "PUT") {
    let body: { input?: unknown; verdict?: unknown };
    try {
      body = (await request.json()) as { input?: unknown; verdict?: unknown };
    } catch {
      return json({ error: "invalid_json" }, 400);
    }
    const normalized = normalizeDecisionHostname(body?.input);
    if ("error" in normalized) {
      return json({ error: normalized.error }, 400);
    }
    const verdict = body?.verdict === "BLOCK" || body?.verdict === "ALLOW" ? body.verdict : null;
    if (!verdict) {
      return json({ error: "invalid_verdict" }, 400);
    }
    try {
      await model.upsertOverride(profileId, normalized.hostname, verdict);
    } catch {
      return json({ error: "authorization_store_unavailable" }, 503);
    }
    await pipeline.clearCache(profileId, false, env);
    return json({ success: true, hostname: normalized.hostname, verdict });
  }

  if (action === "override" && request.method === "DELETE") {
    let body: { input?: unknown };
    try {
      body = (await request.json()) as { input?: unknown };
    } catch {
      return json({ error: "invalid_json" }, 400);
    }
    const normalized = normalizeDecisionHostname(body?.input);
    if ("error" in normalized) {
      return json({ error: normalized.error }, 400);
    }
    try {
      await model.deleteOverride(profileId, normalized.hostname);
    } catch {
      return json({ error: "authorization_store_unavailable" }, 503);
    }
    await pipeline.clearCache(profileId, false, env);
    return json({ success: true, hostname: normalized.hostname, restored: "automatic" });
  }

  return new Response("Not Found", { status: 404 });
}
