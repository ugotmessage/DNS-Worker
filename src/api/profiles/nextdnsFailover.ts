import { Env, User, ExecutionContext, Profile, ProfileSettings } from "../../types";
import { ProfileModel } from "../../models/profile";
import { rebuildRefsFromLegacy } from "../../lib/dnsRegistry/sync";
import { DomainDecisionModel } from "../../models/domainDecision";
import { NextDnsFailoverModel } from "../../models/nextdnsFailover";
import { pipeline } from "../../pipeline";
import { fingerprintClassifierConfig } from "../../lib/domainDecisions/fingerprint";
import { readDomainDecisionSettings } from "../../lib/domainDecisions/settings";
import { invalidateLearnedForSettings, sanitizePersistedDomainDecisions } from "../../lib/nextdnsFailover/persist";
import { runImmediateHealthChecks } from "../../lib/nextdnsFailover/jobs";
import { readAccountGroupUsage } from "../../lib/nextdnsFailover/quota";
import { selectActiveSource } from "../../lib/nextdnsFailover/selector";
import {
  healthChecksEnabled,
  readFailoverSettings,
  resolvedEndpoints
} from "../../lib/nextdnsFailover/settings";
import { sendTelegramNow } from "../../lib/nextdnsFailover/telegram";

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

function publicEndpoint(endpoint: { id: string; name: string; url: string; enabled: boolean; order: number; account_group: string }) {
  return {
    id: endpoint.id,
    name: endpoint.name,
    url: endpoint.url,
    enabled: endpoint.enabled,
    order: endpoint.order,
    account_group: endpoint.account_group
  };
}

export async function handleProfileNextDnsFailoverRequest(
  request: Request,
  env: Env,
  _user: User,
  profile: Profile,
  pathParts: string[],
  ctx: ExecutionContext
): Promise<Response> {
  const profileId = profile.id;
  const settings = parseSettings(profile);
  if (!settings) return json({ error: "profile_settings_unavailable" }, 503);

  const action = pathParts[4];
  const failover = readFailoverSettings(settings);
  const feature = readDomainDecisionSettings(settings);
  const model = new NextDnsFailoverModel(env.DB);

  if (!action && request.method === "GET") {
    try {
      const healthRows = await model.listHealth(profileId);
      const state = await model.getFailoverState(profileId);
      const selected = healthChecksEnabled(failover)
        ? await selectActiveSource({
          db: env.DB,
          profileId,
          failover,
          endpoints: resolvedEndpoints(settings),
          allowRetest: false
        })
        : { endpoint: resolvedEndpoints(settings)[0] || null, switched: false, reason: "legacy", allUnavailable: false };
      const usage = await readAccountGroupUsage(env.DB, profileId, resolvedEndpoints(settings), failover.quota);
      return json({
        endpoints: failover.endpoints.map(publicEndpoint),
        health: failover.health || null,
        quota: failover.quota,
        telegram: {
          enabled: failover.telegram.enabled,
          chat_id: failover.telegram.chat_id,
          token_configured: await model.hasTelegramToken(profileId)
        },
        status: {
          active_endpoint_id: selected.endpoint?.id || state?.active_endpoint_id || null,
          active_endpoint_name: selected.endpoint?.name || null,
          all_unavailable: selected.allUnavailable,
          health: healthRows.map((row) => ({
            endpoint_id: row.endpoint_id,
            status: row.status,
            last_check_at: row.last_check_at,
            last_success_at: row.last_success_at,
            consecutive_failures: row.consecutive_failures,
            consecutive_successes: row.consecutive_successes
          }))
        },
        usage,
        classifier_configured: Boolean(feature.classifier_url)
      });
    } catch {
      return json({ error: "authorization_store_unavailable" }, 503);
    }
  }

  if (!action && request.method === "PATCH") {
    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return json({ error: "invalid_json" }, 400);
    }
    const previous = settings.domain_decisions;
    const incoming = {
      enabled: previous?.enabled ?? feature.enabled,
      classifier_url: previous?.classifier_url ?? feature.classifier_url,
      learning_enabled: previous?.learning_enabled ?? feature.learning_enabled,
      unknown_policy: previous?.unknown_policy ?? feature.unknown_policy,
      ...previous,
      ...body
    };
    const sanitized = sanitizePersistedDomainDecisions(incoming, previous);
    if (!sanitized.ok) return json({ error: sanitized.error }, 400);
    const nextSettings: ProfileSettings = { ...settings, domain_decisions: sanitized.value };
    try {
      await new ProfileModel(env.DB).updateSettings(profileId, nextSettings);
      await rebuildRefsFromLegacy(env.DB, profile, env).catch(() => {});
      await invalidateLearnedForSettings(new DomainDecisionModel(env.DB), profileId, nextSettings);
      if (typeof body.telegram_bot_token === "string") {
        const token = body.telegram_bot_token.trim();
        if (!token) await model.clearTelegramToken(profileId);
        else await model.setTelegramToken(profileId, token);
      }
    } catch {
      return json({ error: "authorization_store_unavailable" }, 503);
    }
    ctx.waitUntil((async () => {
      await pipeline.clearCache(profileId, false, env);
      if (healthChecksEnabled(readFailoverSettings(nextSettings))) {
        await runImmediateHealthChecks({ env, profileId, settings: nextSettings });
      }
    })());
    return json({ success: true });
  }

  if (action === "check" && request.method === "POST") {
    let body: { endpoint_id?: unknown } = {};
    try {
      body = (await request.json()) as { endpoint_id?: unknown };
    } catch {
      body = {};
    }
    if (!healthChecksEnabled(failover)) {
      return json({ error: "health_not_configured" }, 400);
    }
    try {
      await runImmediateHealthChecks({
        env,
        profileId,
        settings,
        endpointId: typeof body.endpoint_id === "string" ? body.endpoint_id : undefined
      });
      return json({ success: true });
    } catch {
      return json({ error: "health_check_failed" }, 503);
    }
  }

  if (action === "clear-learned" && request.method === "POST") {
    let body: { endpoint_id?: unknown };
    try {
      body = (await request.json()) as { endpoint_id?: unknown };
    } catch {
      return json({ error: "invalid_json" }, 400);
    }
    const endpointId = typeof body.endpoint_id === "string" ? body.endpoint_id : "";
    const endpoint = resolvedEndpoints(settings).find((row) => row.id === endpointId);
    if (!endpoint) return json({ error: "unknown_endpoint" }, 400);
    try {
      const fp = await fingerprintClassifierConfig(endpoint.url);
      await new DomainDecisionModel(env.DB).deleteLearnedForFingerprint(profileId, fp);
      await pipeline.clearCache(profileId, false, env);
      if (healthChecksEnabled(failover)) {
        await runImmediateHealthChecks({ env, profileId, settings, endpointId });
      }
      return json({ success: true });
    } catch {
      return json({ error: "authorization_store_unavailable" }, 503);
    }
  }

  if (action === "telegram-test" && request.method === "POST") {
    try {
      const token = await model.getTelegramToken(profileId);
      if (!token || !failover.telegram.chat_id) {
        return json({ error: "telegram_not_configured" }, 400);
      }
      const sent = await sendTelegramNow({
        token,
        chatId: failover.telegram.chat_id,
        message: "DNS Worker Telegram test."
      });
      if (!sent.ok) return json({ error: "telegram_send_failed" }, 502);
      return json({ success: true });
    } catch {
      return json({ error: "telegram_send_failed" }, 502);
    }
  }

  return new Response("Not Found", { status: 404 });
}
