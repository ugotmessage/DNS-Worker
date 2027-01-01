/**
 * Account-level DNS registry API: /api/account/dns-registry
 *
 * GET    /                        entries + builtins + groups + telegram (+auto-migrate)
 * POST   /                        add entry (paste URL or NextDNS id), checks immediately
 * PATCH  /:id                     rename / account group / enabled
 * DELETE /:id                     refused while referenced (409 + references)
 * POST   /:id/check               run health check now
 * PUT    /groups/:group           health domains/intervals + quota policy
 * PUT    /telegram                owner-level Telegram settings
 * POST   /telegram-test           send a test message
 */
import { Env, User, ExecutionContext } from "../../types";
import { DnsRegistryModel, DnsRegistryGroup } from "../../models/dnsRegistry";
import { pipeline } from "../../pipeline";
import { generateId } from "../../utils/crypto";
import { taipeiMonthBounds } from "../../lib/nextdnsQuota";
import { sendTelegramNow } from "../../lib/nextdnsFailover/telegram";
import { sanitizeHealthConfig, sanitizeQuotaPolicy } from "../../lib/nextdnsFailover/settings";
import {
  builtinDnsEntries,
  defaultDnsName,
  DnsRegistryEntry,
  isBuiltinId,
  maskedDnsUrl,
  sanitizeAccountGroup,
  sanitizeDnsName,
  validateDnsUrl
} from "../../lib/dnsRegistry/core";
import {
  migrateOwnerToRegistry,
  referencesForEntry,
  syncOwnerProfiles
} from "../../lib/dnsRegistry/sync";
import { runRegistryHealthCheck } from "../../lib/dnsRegistry/health";

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

async function usageByUrl(env: Env, ownerId: string): Promise<Map<string, number>> {
  const { start, end } = taipeiMonthBounds();
  const usage = new Map<string, number>();
  try {
    const { results } = await env.DB.prepare(
      `SELECT v.upstream_url AS url, COUNT(*) AS n
         FROM nextdns_upstream_visits v
         JOIN profiles p ON p.id = v.profile_id
        WHERE p.owner_id = ? AND v.timestamp >= ? AND v.timestamp <= ?
        GROUP BY v.upstream_url`
    ).bind(ownerId, start, end).all<{ url: string; n: number }>();
    for (const row of results || []) usage.set(row.url, Number(row.n || 0));
  } catch { /* visits table may not exist on very old DBs */ }
  try {
    const { results } = await env.DB.prepare(
      `SELECT l.upstream AS url, COUNT(*) AS n
         FROM logs l
         JOIN profiles p ON p.id = l.profile_id
        WHERE p.owner_id = ? AND l.timestamp >= ? AND l.timestamp <= ?
          AND l.upstream IS NOT NULL AND l.upstream != ''
        GROUP BY l.upstream`
    ).bind(ownerId, start, end).all<{ url: string; n: number }>();
    for (const row of results || []) {
      // NextDNS counts come from the visits table (teacher probes included);
      // logs would double-count upstream NextDNS queries.
      if (!usage.has(row.url)) usage.set(row.url, Number(row.n || 0));
    }
  } catch { /* logs optional */ }
  return usage;
}

async function publicEntry(env: Env, ownerId: string, entry: DnsRegistryEntry, usage: Map<string, number>) {
  const references = await referencesForEntry(env.DB, ownerId, entry.id, entry.url);
  return {
    id: entry.id,
    name: entry.name,
    url: entry.builtin ? entry.url : undefined,
    masked_url: maskedDnsUrl(entry.url),
    kind: entry.kind,
    account_group: entry.account_group,
    enabled: entry.enabled,
    builtin: Boolean(entry.builtin),
    health_status: entry.health_status,
    last_check_at: entry.last_check_at,
    last_success_at: entry.last_success_at,
    last_reason: entry.last_reason,
    usage_month: usage.get(entry.normalized_url) || 0,
    references,
    reference_count: references.length
  };
}

export async function handleDnsRegistryRequest(
  request: Request,
  env: Env,
  user: User,
  pathParts: string[],
  ctx: ExecutionContext
): Promise<Response> {
  const model = new DnsRegistryModel(env.DB);
  const sub = pathParts[3];
  const now = Math.floor(Date.now() / 1000);
  const clearCaches = async (profileIds: string[]) => {
    for (const id of profileIds) {
      ctx.waitUntil(pipeline.clearCache(id, false, env).catch(() => {}));
    }
  };

  try {
    if (!sub && request.method === "GET") {
      await migrateOwnerToRegistry(env.DB, user.id, env);
      const usage = await usageByUrl(env, user.id);
      const entries = await model.listByOwner(user.id);
      const groups = await model.listGroups(user.id);
      const telegram = await model.getTelegram(user.id);
      return json({
        entries: await Promise.all(entries.map((e) => publicEntry(env, user.id, e, usage))),
        builtins: await Promise.all(builtinDnsEntries(env).map((e) => publicEntry(env, user.id, e, usage))),
        groups: groups.map((g) => ({
          ...g,
          usage_month: entries
            .filter((e) => e.account_group === g.account_group)
            .reduce((sum, e) => sum + (usage.get(e.normalized_url) || 0), 0)
        })),
        telegram: {
          enabled: Boolean(telegram?.enabled),
          chat_id: telegram?.chat_id || "",
          token_configured: Boolean(telegram?.has_token)
        }
      });
    }

    if (!sub && request.method === "POST") {
      let body: Record<string, unknown>;
      try { body = await request.json() as Record<string, unknown>; }
      catch { return json({ error: "invalid_json" }, 400); }
      const checked = validateDnsUrl(body.url ?? body.input);
      if (!checked.ok) return json({ error: checked.error }, 400);
      const group = sanitizeAccountGroup(body.account_group);
      if (!group) return json({ error: "invalid_account_group" }, 400);
      const name = sanitizeDnsName(body.name, checked.url);
      if (!name) return json({ error: "invalid_dns_name" }, 400);

      const builtin = builtinDnsEntries(env).find((e) => e.normalized_url === checked.url);
      if (builtin) {
        const usage = await usageByUrl(env, user.id);
        return json({ entry: await publicEntry(env, user.id, builtin, usage), existed: true, builtin: true });
      }
      const existing = await model.getByNormalizedUrl(user.id, checked.url);
      if (existing) {
        const usage = await usageByUrl(env, user.id);
        return json({ entry: await publicEntry(env, user.id, existing, usage), existed: true });
      }
      const entry: DnsRegistryEntry = {
        id: generateId(16),
        owner_id: user.id,
        name: name || defaultDnsName(checked.url),
        url: checked.url,
        normalized_url: checked.url,
        kind: checked.kind,
        account_group: group,
        enabled: true,
        health_status: "unknown",
        last_check_at: null,
        last_success_at: null,
        consecutive_failures: 0,
        consecutive_successes: 0,
        last_reason: null,
        created_at: now,
        updated_at: now
      };
      await model.insert(entry);
      await runRegistryHealthCheck({ db: env.DB, entry }).catch(() => null);
      const fresh = await model.getById(user.id, entry.id);
      const usage = await usageByUrl(env, user.id);
      return json({ entry: await publicEntry(env, user.id, fresh || entry, usage), existed: false }, 201);
    }

    if (sub === "groups" && request.method === "PUT") {
      const groupName = decodeURIComponent(pathParts[4] || "");
      const group = sanitizeAccountGroup(groupName);
      if (!group) return json({ error: "invalid_account_group" }, 400);
      let body: Record<string, unknown>;
      try { body = await request.json() as Record<string, unknown>; }
      catch { return json({ error: "invalid_json" }, 400); }
      const health = sanitizeHealthConfig(body.health, false);
      if (!health.ok) return json({ error: health.error }, 400);
      const quota = sanitizeQuotaPolicy(body.quota);
      if (!quota.ok) return json({ error: quota.error }, 400);
      if (quota.value.designated_backup_id) {
        const backup = await model.getById(user.id, quota.value.designated_backup_id);
        if (!backup || backup.kind !== "nextdns") {
          return json({ error: "designated_backup_missing" }, 400);
        }
      }
      const row: DnsRegistryGroup = {
        owner_id: user.id,
        account_group: group,
        health_block_domain: health.value?.expected_block_domain || null,
        health_allow_domain: health.value?.expected_allow_domain || null,
        primary_interval_sec: health.value?.primary_interval_sec || 900,
        backup_interval_sec: health.value?.backup_interval_sec || 3600,
        monthly_budget: quota.value.monthly_budget ?? null,
        auto_failover_on_threshold: quota.value.auto_failover_on_threshold,
        designated_backup_id: quota.value.designated_backup_id || null,
        alert_threshold: quota.value.alert_threshold,
        updated_at: now
      };
      await model.upsertGroup(row);
      await clearCaches(await syncOwnerProfiles(env.DB, user.id, env));
      return json({ success: true, group: row });
    }

    if (sub === "telegram" && request.method === "PUT") {
      let body: Record<string, unknown>;
      try { body = await request.json() as Record<string, unknown>; }
      catch { return json({ error: "invalid_json" }, 400); }
      const chatId = typeof body.chat_id === "string" ? body.chat_id.trim() : "";
      if (chatId && !/^-?\d{1,20}$/.test(chatId)) return json({ error: "invalid_telegram_chat_id" }, 400);
      const enabled = body.enabled === true;
      if (enabled && !chatId) return json({ error: "telegram_chat_id_required" }, 400);
      const tokenField = body.bot_token;
      await model.upsertTelegram(user.id, {
        enabled,
        chat_id: chatId,
        bot_token: typeof tokenField === "string" ? (tokenField.trim() || null) : undefined
      }, now);
      await clearCaches(await syncOwnerProfiles(env.DB, user.id, env));
      const telegram = await model.getTelegram(user.id);
      return json({
        success: true,
        telegram: { enabled: Boolean(telegram?.enabled), chat_id: telegram?.chat_id || "", token_configured: Boolean(telegram?.has_token) }
      });
    }

    if (sub === "telegram-test" && request.method === "POST") {
      const telegram = await model.getTelegram(user.id);
      const token = await model.getTelegramToken(user.id);
      if (!token || !telegram?.chat_id) return json({ error: "telegram_not_configured" }, 400);
      const sent = await sendTelegramNow({ token, chatId: telegram.chat_id, message: "DNS Worker Telegram test." });
      if (!sent.ok) return json({ error: "telegram_send_failed" }, 502);
      return json({ success: true });
    }

    if (sub && !isBuiltinId(sub)) {
      const entry = await model.getById(user.id, sub);
      if (!entry) return json({ error: "dns_entry_not_found" }, 404);
      const action = pathParts[4];

      if (!action && request.method === "PATCH") {
        let body: Record<string, unknown>;
        try { body = await request.json() as Record<string, unknown>; }
        catch { return json({ error: "invalid_json" }, 400); }
        const fields: Partial<Pick<DnsRegistryEntry, "name" | "account_group" | "enabled">> = {};
        if (body.name !== undefined) {
          const name = sanitizeDnsName(body.name, entry.url);
          if (!name) return json({ error: "invalid_dns_name" }, 400);
          fields.name = name;
        }
        if (body.account_group !== undefined) {
          const group = sanitizeAccountGroup(body.account_group);
          if (!group) return json({ error: "invalid_account_group" }, 400);
          fields.account_group = group;
        }
        if (body.enabled !== undefined) {
          if (typeof body.enabled !== "boolean") return json({ error: "invalid_enabled" }, 400);
          fields.enabled = body.enabled;
        }
        await model.update(user.id, entry.id, fields, now);
        await clearCaches(await syncOwnerProfiles(env.DB, user.id, env));
        const fresh = await model.getById(user.id, entry.id);
        const usage = await usageByUrl(env, user.id);
        return json({ entry: await publicEntry(env, user.id, fresh || entry, usage) });
      }

      if (!action && request.method === "DELETE") {
        const references = await referencesForEntry(env.DB, user.id, entry.id, entry.url);
        if (references.length) {
          return json({ error: "dns_entry_referenced", references }, 409);
        }
        await model.delete(user.id, entry.id);
        return json({ success: true });
      }

      if (action === "check" && request.method === "POST") {
        const references = await referencesForEntry(env.DB, user.id, entry.id, entry.url);
        const result = await runRegistryHealthCheck({
          db: env.DB,
          entry,
          quotaProfileId: references[0]?.profile_id
        });
        const fresh = await model.getById(user.id, entry.id);
        const usage = await usageByUrl(env, user.id);
        return json({ result, entry: await publicEntry(env, user.id, fresh || entry, usage) });
      }
    }

    if (sub && isBuiltinId(sub)) {
      return json({ error: "builtin_dns_readonly" }, 403);
    }

    return json({ error: "not_found" }, 404);
  } catch (err) {
    console.error("[dns-registry] request failed", err instanceof Error ? err.message : err);
    return json({ error: "dns_registry_unavailable" }, 503);
  }
}
