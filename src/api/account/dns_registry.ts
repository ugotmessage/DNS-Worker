/**
 * Account-level DNS registry API: /api/account/dns-registry
 *
 * GET    /                        entries + builtins + groups + telegram (+auto-migrate)
 * POST   /                        add entry (paste URL or NextDNS id), checks immediately
 * PATCH  /:id                     rename / account group / enabled / check
 *                                  interval / filtering test domains (group-shared,
 *                                  re-checks immediately when domains are set)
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
import { sanitizeHealthConfig, sanitizeHealthDomain, sanitizeQuotaPolicy } from "../../lib/nextdnsFailover/settings";
import {
  builtinDnsEntries,
  defaultDnsName,
  DnsRegistryEntry,
  effectiveCheckIntervalSec,
  isBuiltinId,
  isFilteringKind,
  maskedDnsUrl,
  sanitizeAccountGroup,
  sanitizeCheckIntervalSec,
  sanitizeDnsName,
  validateDnsUrl
} from "../../lib/dnsRegistry/core";
import {
  migrateOwnerToRegistry,
  referencesForEntry,
  syncOwnerProfiles
} from "../../lib/dnsRegistry/sync";
import { runRegistryHealthCheck } from "../../lib/dnsRegistry/health";
import {
  resolveSharedFilterCheck,
  type SharedFilterCheckDomains
} from "../../lib/dnsRegistry/filterCheck";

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

async function publicEntry(
  env: Env,
  ownerId: string,
  entry: DnsRegistryEntry,
  usage: Map<string, number>,
  groups?: DnsRegistryGroup[],
  sharedFilterCheck?: SharedFilterCheckDomains | null
) {
  const references = await referencesForEntry(env.DB, ownerId, entry.id, entry.url);
  const groupList = groups ?? await new DnsRegistryModel(env.DB).listGroups(ownerId).catch(() => []);
  const group = groupList.find((g) => g.account_group === entry.account_group);
  const isPrimary = references.some((r) => r.teacher_order === 0);
  // What this entry verifies against: its last round's record when it
  // has one, otherwise the manual group override, otherwise the
  // account's one shared auto-picked question — so a backup that has
  // never been checked yet still shows the question it will be asked,
  // instead of claiming no test domain exists.
  const filtering = isFilteringKind(entry.kind);
  const filterCheck = !filtering
    ? { source: null, block: null, allow: null }
    : entry.filter_check_source
      ? {
          source: entry.filter_check_source,
          block: entry.filter_check_block_domain ?? null,
          allow: entry.filter_check_allow_domain ?? null
        }
      : group?.health_block_domain
        ? { source: "manual" as const, block: group.health_block_domain, allow: group.health_allow_domain ?? null }
        : sharedFilterCheck
          ? { source: "auto" as const, block: sharedFilterCheck.blockDomain, allow: sharedFilterCheck.allowDomain }
          : { source: null, block: null, allow: null };
  return {
    id: entry.id,
    name: entry.name,
    // Owner-scoped API: the edit form needs the full address; the list
    // still displays masked_url.
    url: entry.url,
    masked_url: maskedDnsUrl(entry.url),
    kind: entry.kind,
    account_group: entry.account_group,
    enabled: entry.enabled,
    builtin: Boolean(entry.builtin),
    health_status: entry.health_status,
    last_check_at: entry.last_check_at,
    last_success_at: entry.last_success_at,
    last_reason: entry.last_reason,
    // Explicit per-entry interval (null = inherit) plus the interval the
    // scheduler will actually use, so the UI never has to guess.
    check_interval_sec: entry.check_interval_sec ?? null,
    effective_check_interval_sec: effectiveCheckIntervalSec(entry, group, isPrimary),
    // Filtering test domains live on the account group (shared by every
    // filtering entry in it); surfaced per entry so the edit form can show
    // and change them where the status is displayed.
    health_block_domain: isFilteringKind(entry.kind) ? (group?.health_block_domain ?? null) : null,
    health_allow_domain: isFilteringKind(entry.kind) ? (group?.health_allow_domain ?? null) : null,
    // How filtering is verified and with which domains, so the UI can
    // say "auto (learned-verdict domains)" vs "manual test domains"
    // and list the exact domains probed.
    filter_check_source: filterCheck.source,
    filter_check_block_domain: filterCheck.block,
    filter_check_allow_domain: filterCheck.allow,
    filter_check_last_probed: isFilteringKind(entry.kind) ? (entry.filter_check_last_probed ?? null) : null,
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
      // Pick (or seed) the account's shared test question so every
      // filtering entry shows the same question and profile failover
      // health materializes even before the next probe round.
      const sharedFilterCheck = await resolveSharedFilterCheck(env.DB, user.id).catch(() => null);
      if (sharedFilterCheck) await syncOwnerProfiles(env.DB, user.id, env).catch(() => []);
      const usage = await usageByUrl(env, user.id);
      const entries = await model.listByOwner(user.id);
      const groups = await model.listGroups(user.id);
      const telegram = await model.getTelegram(user.id);
      return json({
        entries: await Promise.all(
          entries.map((e) => publicEntry(env, user.id, e, usage, groups, sharedFilterCheck))
        ),
        builtins: await Promise.all(builtinDnsEntries(env).map((e) => publicEntry(env, user.id, e, usage, groups))),
        shared_filter_check: sharedFilterCheck
          ? { block_domain: sharedFilterCheck.blockDomain, allow_domain: sharedFilterCheck.allowDomain }
          : null,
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
        check_interval_sec: null,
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
      const rawHealthDomains = (body.health && typeof body.health === "object")
        ? body.health as Record<string, unknown>
        : null;
      const groupBlockRaw = typeof rawHealthDomains?.expected_block_domain === "string"
        ? rawHealthDomains.expected_block_domain.trim() : "";
      const groupAllowRaw = typeof rawHealthDomains?.expected_allow_domain === "string"
        ? rawHealthDomains.expected_allow_domain.trim() : "";
      let groupBlockDomain: string | null = null;
      let groupAllowDomain: string | null = null;
      if (groupBlockRaw) {
        groupBlockDomain = sanitizeHealthDomain(groupBlockRaw);
        if (!groupBlockDomain) return json({ error: "invalid_health_domains" }, 400);
      }
      if (groupAllowRaw) {
        groupAllowDomain = sanitizeHealthDomain(groupAllowRaw);
        if (!groupAllowDomain) return json({ error: "invalid_health_domains" }, 400);
      }
      if (groupBlockDomain && groupBlockDomain === groupAllowDomain) {
        return json({ error: "health_domains_must_differ" }, 400);
      }
      if (!health.ok && groupBlockDomain) return json({ error: health.error }, 400);
      const quota = sanitizeQuotaPolicy(body.quota);
      if (!quota.ok) return json({ error: quota.error }, 400);
      if (quota.value.designated_backup_id) {
        const backup = await model.getById(user.id, quota.value.designated_backup_id);
        if (!backup || backup.kind !== "nextdns") {
          return json({ error: "designated_backup_missing" }, 400);
        }
      }
      // Empty test domains clear the domains but must not reset the
      // submitted default intervals back to 900/3600.
      const rawHealth = (body.health && typeof body.health === "object")
        ? body.health as Record<string, unknown>
        : null;
      const submittedInterval = (value: unknown, fallback: number) => {
        const n = Number(value);
        return Number.isInteger(n) && n >= 60 && n <= 86400 ? n : fallback;
      };
      const row: DnsRegistryGroup = {
        owner_id: user.id,
        account_group: group,
        health_block_domain: groupBlockDomain,
        health_allow_domain: groupAllowDomain,
        primary_interval_sec: (health.ok ? health.value?.primary_interval_sec : undefined)
          || submittedInterval(rawHealth?.primary_interval_sec, 900),
        backup_interval_sec: (health.ok ? health.value?.backup_interval_sec : undefined)
          || submittedInterval(rawHealth?.backup_interval_sec, 3600),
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
        const fields: Partial<DnsRegistryEntry> = {};
        // URL edit: same validation as add. References follow the entry
        // id; legacy profile fields are re-materialized below and caches
        // cleared, then the entry is re-checked against the new URL.
        let urlChanged = false;
        if (body.url !== undefined) {
          const checked = validateDnsUrl(body.url);
          if (!checked.ok) return json({ error: checked.error }, 400);
          if (checked.url !== entry.normalized_url) {
            const duplicate = await model.getByNormalizedUrl(user.id, checked.url);
            const builtinDuplicate = builtinDnsEntries(env).some((e) => e.normalized_url === checked.url);
            if ((duplicate && duplicate.id !== entry.id) || builtinDuplicate) {
              return json({ error: "dns_url_already_exists" }, 409);
            }
            // Type guard: profiles referencing this entry in a role the
            // new kind cannot fill would break, so refuse with a reason
            // instead of silently leaving a broken reference.
            const references = await referencesForEntry(env.DB, user.id, entry.id, entry.url);
            const roles = new Set(references.flatMap((r) => r.roles));
            if (roles.has("teacher") && !isFilteringKind(checked.kind)) {
              return json({ error: "dns_url_kind_conflict_filtering" }, 409);
            }
            if (roles.has("allow_resolver") && isFilteringKind(checked.kind)) {
              return json({ error: "dns_url_kind_conflict_allow_resolver" }, 409);
            }
            fields.url = checked.url;
            fields.normalized_url = checked.url;
            fields.kind = checked.kind;
            // This entry's health record belongs to the old URL, so it
            // resets and the immediate re-check below re-verifies from
            // scratch. The shared test question is the account's, not
            // this entry's, and is not cleared: the new URL is asked
            // the same question as every other filtering entry.
            fields.health_status = "unknown";
            fields.last_check_at = null;
            fields.last_success_at = null;
            fields.last_reason = null;
            fields.filter_check_source = null;
            fields.filter_check_block_domain = null;
            fields.filter_check_allow_domain = null;
            fields.filter_check_last_probed = null;
            urlChanged = true;
          }
        }
        if (body.name !== undefined) {
          const name = sanitizeDnsName(body.name, fields.url || entry.url);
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
        if (body.check_interval_sec !== undefined) {
          const interval = sanitizeCheckIntervalSec(body.check_interval_sec);
          if (!interval.ok) return json({ error: "invalid_check_interval" }, 400);
          fields.check_interval_sec = interval.value;
        }
        // Filtering test domains are shared by the account group; editing
        // them from one entry updates the group and re-checks immediately
        // so the filtering status reflects the new domains right away.
        const domainsProvided =
          body.health_block_domain !== undefined || body.health_allow_domain !== undefined;
        if (domainsProvided) {
          if (!isFilteringKind(fields.kind || entry.kind)) return json({ error: "filtering_domains_not_applicable" }, 400);
          const blockRaw = typeof body.health_block_domain === "string" ? body.health_block_domain.trim() : "";
          const allowRaw = typeof body.health_allow_domain === "string" ? body.health_allow_domain.trim() : "";
          const targetGroup = fields.account_group || entry.account_group;
          const groups = await model.listGroups(user.id);
          const existing = groups.find((g) => g.account_group === targetGroup);
          let blockDomain: string | null = null;
          let allowDomain: string | null = null;
          if (blockRaw) {
            blockDomain = sanitizeHealthDomain(blockRaw);
            if (!blockDomain) return json({ error: "invalid_health_domains" }, 400);
          }
          if (allowRaw) {
            allowDomain = sanitizeHealthDomain(allowRaw);
            if (!allowDomain) return json({ error: "invalid_health_domains" }, 400);
          }
          if (blockDomain && blockDomain === allowDomain) {
            return json({ error: "health_domains_must_differ" }, 400);
          }
          await model.upsertGroup({
            owner_id: user.id,
            account_group: targetGroup,
            health_block_domain: blockDomain,
            health_allow_domain: allowDomain,
            primary_interval_sec: existing?.primary_interval_sec || 900,
            backup_interval_sec: existing?.backup_interval_sec || 3600,
            monthly_budget: existing?.monthly_budget ?? null,
            auto_failover_on_threshold: existing?.auto_failover_on_threshold ?? false,
            designated_backup_id: existing?.designated_backup_id ?? null,
            alert_threshold: existing?.alert_threshold ?? 0.8,
            updated_at: now
          });
        }
        await model.update(user.id, entry.id, fields, now);
        await clearCaches(await syncOwnerProfiles(env.DB, user.id, env));
        if (domainsProvided || urlChanged) {
          const updated = await model.getById(user.id, entry.id);
          const references = await referencesForEntry(env.DB, user.id, entry.id, updated?.url || entry.url);
          await runRegistryHealthCheck({
            db: env.DB,
            entry: updated || entry,
            quotaProfileId: references[0]?.profile_id,
            fullCheck: true
          }).catch(() => null);
        }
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
          quotaProfileId: references[0]?.profile_id,
          fullCheck: true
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
