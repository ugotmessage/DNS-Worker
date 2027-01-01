/**
 * Registry <-> profile synchronization and legacy migration.
 *
 * Profiles store references; the legacy URL fields the pipeline and the
 * NextDNS failover engine read are materialized from those references.
 * Materialization is idempotent and never deletes legacy fields, so a
 * profile without references keeps resolving exactly as before.
 */
import { D1Database } from "@cloudflare/workers-types";
import { Profile, ProfileSettings } from "../../types";
import { DnsRegistryModel, DnsRegistryGroup } from "../../models/dnsRegistry";
import { ProfileModel } from "../../models/profile";
import { generateId } from "../../utils/crypto";
import {
  builtinEntryById,
  builtinEntryByUrl,
  DEFAULT_ALLOW_RESOLVER_IDS,
  defaultDnsName,
  DnsRefs,
  DnsRegistryEntry,
  isBuiltinId,
  normalizeDnsUrl,
  readDnsRefs,
  validateDnsUrl
} from "./core";
import { resolveSharedFilterCheck } from "./filterCheck";

export interface RegistryEnv {
  PRESET_UPSTREAMS?: string;
}

export async function resolveDnsEntry(
  db: D1Database,
  ownerId: string,
  id: string,
  env?: RegistryEnv
): Promise<DnsRegistryEntry | null> {
  if (isBuiltinId(id)) return builtinEntryById(id, env);
  return new DnsRegistryModel(db).getById(ownerId, id);
}

export async function validateDnsRefs(
  db: D1Database,
  ownerId: string,
  refs: DnsRefs,
  env?: RegistryEnv
): Promise<{ ok: true; entries: Map<string, DnsRegistryEntry> } | { ok: false; error: string }> {
  const entries = new Map<string, DnsRegistryEntry>();
  const load = async (id: string): Promise<DnsRegistryEntry | null> => {
    if (!entries.has(id)) {
      const entry = await resolveDnsEntry(db, ownerId, id, env);
      if (entry) entries.set(id, entry);
    }
    return entries.get(id) || null;
  };
  const dedupe = (ids: string[]) => [...new Set(ids)];
  refs.teacher_ids = dedupe(refs.teacher_ids);
  refs.allow_resolver_ids = dedupe(refs.allow_resolver_ids);
  refs.disabled_teacher_ids = dedupe(refs.disabled_teacher_ids || []);
  if (refs.teacher_ids.length > 8) return { ok: false, error: "too_many_teachers" };
  if (refs.allow_resolver_ids.length < 1) return { ok: false, error: "allow_resolver_required" };
  if (refs.allow_resolver_ids.length > 4) return { ok: false, error: "too_many_allow_resolvers" };
  for (const id of refs.teacher_ids) {
    const entry = await load(id);
    if (!entry) return { ok: false, error: "unknown_teacher" };
    if (entry.kind !== "nextdns") return { ok: false, error: "teacher_must_be_nextdns" };
  }
  for (const id of refs.allow_resolver_ids) {
    const entry = await load(id);
    if (!entry) return { ok: false, error: "unknown_allow_resolver" };
    // NextDNS as allow-resolver would double-count quota: the teacher was
    // already asked about this domain.
    if (entry.kind === "nextdns") return { ok: false, error: "allow_resolver_must_not_be_nextdns" };
  }
  if (refs.upstream_id) {
    const entry = await load(refs.upstream_id);
    if (!entry) return { ok: false, error: "unknown_upstream" };
  }
  return { ok: true, entries };
}

/**
 * Rewrite legacy URL fields from references. Pure: caller supplies the
 * resolved entries and group/telegram policy.
 */
export function materializeSettings(
  settings: ProfileSettings,
  refs: DnsRefs,
  entries: Map<string, DnsRegistryEntry>,
  groups: DnsRegistryGroup[],
  telegram: { enabled: boolean; chat_id: string } | null,
  sharedFilterCheck?: { blockDomain: string; allowDomain: string | null } | null
): ProfileSettings {
  const next: ProfileSettings = { ...settings, dns_refs: refs };
  const disabled = new Set(refs.disabled_teacher_ids || []);

  if (refs.upstream_id && entries.get(refs.upstream_id)) {
    next.upstream = [entries.get(refs.upstream_id)!.url];
  }

  const allowUrls = refs.allow_resolver_ids
    .map((id) => entries.get(id)?.url)
    .filter((url): url is string => Boolean(url));
  next.allow_resolvers = allowUrls.length
    ? allowUrls
    : DEFAULT_ALLOW_RESOLVER_IDS.map((id) => builtinEntryById(id)!.url);

  const teachers = refs.teacher_ids
    .map((id) => entries.get(id))
    .filter((entry): entry is DnsRegistryEntry => Boolean(entry));
  const previous = settings.domain_decisions || {};
  const firstGroup = teachers.length
    ? groups.find((g) => g.account_group === teachers[0].account_group)
    : undefined;
  // The system picks its own test question: manual group domains are an
  // advanced override, otherwise the account's one shared auto-picked
  // block domain (from the whole learned-verdict pool) enables health
  // checks and failover switching with no manual setup. The allow side
  // is optional. Every entry probes the same shared question (registry
  // health check); this materialized copy carries the enable flag and
  // intervals for the failover engine. The per-entry record is only a
  // fallback for callers that did not load the shared question.
  const autoBlockDomain = sharedFilterCheck?.blockDomain
    || teachers.find((t) => t.filter_check_block_domain)?.filter_check_block_domain;
  const autoAllowDomain = sharedFilterCheck
    ? sharedFilterCheck.allowDomain
    : teachers.find((t) => t.filter_check_block_domain)?.filter_check_allow_domain;
  const healthBlockDomain = firstGroup?.health_block_domain || autoBlockDomain || null;
  const healthAllowDomain = firstGroup?.health_allow_domain || autoAllowDomain || null;
  const health = teachers.length
    ? (healthBlockDomain
      ? {
          expected_block_domain: healthBlockDomain,
          ...(healthAllowDomain && healthAllowDomain !== healthBlockDomain
            ? { expected_allow_domain: healthAllowDomain }
            : {}),
          primary_interval_sec: firstGroup?.primary_interval_sec || 900,
          backup_interval_sec: firstGroup?.backup_interval_sec || 3600
        }
      : undefined)
    : previous.health;
  const quota = firstGroup
    ? {
        monthly_budget: firstGroup.monthly_budget ?? undefined,
        auto_failover_on_threshold: firstGroup.auto_failover_on_threshold,
        designated_backup_id:
          firstGroup.designated_backup_id && refs.teacher_ids.includes(firstGroup.designated_backup_id)
            ? firstGroup.designated_backup_id
            : undefined,
        alert_threshold: firstGroup.alert_threshold
      }
    : previous.quota;

  next.domain_decisions = {
    ...previous,
    classifier_url: teachers.find((t) => t.enabled && !disabled.has(t.id))?.url,
    endpoints: teachers.map((entry, index) => ({
      id: entry.id,
      name: entry.name,
      url: entry.url,
      enabled: entry.enabled && !disabled.has(entry.id),
      order: index,
      account_group: entry.account_group
    })),
    health,
    quota,
    telegram: telegram
      ? { enabled: telegram.enabled, chat_id: telegram.chat_id }
      : previous.telegram
  };
  return next;
}

async function loadMaterializationContext(db: D1Database, ownerId: string, refs: DnsRefs, env?: RegistryEnv) {
  const model = new DnsRegistryModel(db);
  const entries = new Map<string, DnsRegistryEntry>();
  for (const id of [...refs.teacher_ids, ...refs.allow_resolver_ids, ...(refs.upstream_id ? [refs.upstream_id] : [])]) {
    if (!entries.has(id)) {
      const entry = await resolveDnsEntry(db, ownerId, id, env);
      if (entry) entries.set(id, entry);
    }
  }
  const groups = await model.listGroups(ownerId);
  const telegramRow = await model.getTelegram(ownerId);
  const telegram = telegramRow ? { enabled: telegramRow.enabled, chat_id: telegramRow.chat_id } : null;
  const sharedFilterCheck = await resolveSharedFilterCheck(db, ownerId).catch(() => null);
  return { entries, groups, telegram, sharedFilterCheck };
}

/** Re-materialize one profile from its references. Returns true if changed. */
export async function syncProfileFromRefs(
  db: D1Database,
  profile: Profile,
  env?: RegistryEnv
): Promise<boolean> {
  let settings: ProfileSettings;
  try {
    settings = JSON.parse(profile.settings) as ProfileSettings;
  } catch {
    return false;
  }
  const refs = readDnsRefs(settings);
  if (!refs) return false;
  const { entries, groups, telegram, sharedFilterCheck } =
    await loadMaterializationContext(db, profile.owner_id, refs, env);
  const next = materializeSettings(settings, refs, entries, groups, telegram, sharedFilterCheck);
  if (JSON.stringify(next) === JSON.stringify(settings)) return false;
  await new ProfileModel(db).updateSettings(profile.id, next);
  return true;
}

/** Re-materialize every profile of an owner that carries references. */
export async function syncOwnerProfiles(db: D1Database, ownerId: string, env?: RegistryEnv): Promise<string[]> {
  const { results } = await db
    .prepare("SELECT * FROM profiles WHERE owner_id = ?")
    .bind(ownerId)
    .all<Profile>();
  const changed: string[] = [];
  for (const profile of results || []) {
    if (await syncProfileFromRefs(db, profile, env)) changed.push(profile.id);
  }
  return changed;
}

export interface ProfileReference {
  profile_id: string;
  profile_name: string;
  roles: string[];
  /** Position in the profile's DNS-filtering reference order, when referenced that way. */
  teacher_order?: number | null;
}

/** Which profiles reference an entry (by ref id, or legacy URL pre-migration). */
export async function referencesForEntry(
  db: D1Database,
  ownerId: string,
  entryId: string,
  entryUrl?: string
): Promise<ProfileReference[]> {
  const { results } = await db
    .prepare("SELECT id, name, settings FROM profiles WHERE owner_id = ?")
    .bind(ownerId)
    .all<{ id: string; name: string; settings: string }>();
  const normalized = entryUrl ? normalizeDnsUrl(entryUrl) : "";
  const out: ProfileReference[] = [];
  for (const row of results || []) {
    let settings: ProfileSettings;
    try {
      settings = JSON.parse(row.settings) as ProfileSettings;
    } catch {
      continue;
    }
    const roles: string[] = [];
    const refs = readDnsRefs(settings);
    const teacherOrder = refs ? refs.teacher_ids.indexOf(entryId) : -1;
    if (teacherOrder >= 0) roles.push("teacher");
    if (refs?.allow_resolver_ids.includes(entryId)) roles.push("allow_resolver");
    if (refs?.upstream_id === entryId) roles.push("upstream");
    if (!roles.length && normalized) {
      const legacyUrls = [
        settings.upstream?.[0],
        settings.domain_decisions?.classifier_url,
        ...(settings.domain_decisions?.endpoints || []).map((e) => e.url)
      ];
      if (legacyUrls.some((url) => url && normalizeDnsUrl(url) === normalized)) roles.push("legacy");
    }
    if (roles.length) {
      out.push({
        profile_id: row.id,
        profile_name: row.name,
        roles,
        teacher_order: teacherOrder >= 0 ? teacherOrder : null
      });
    }
  }
  return out;
}

export async function ensureRegistryEntry(
  db: D1Database,
  ownerId: string,
  rawUrl: string,
  name: string | undefined,
  accountGroup: string,
  now: number,
  env?: RegistryEnv
): Promise<DnsRegistryEntry | null> {
  const checked = validateDnsUrl(rawUrl);
  if (!checked.ok) return null;
  const builtin = builtinEntryByUrl(checked.url, env);
  if (builtin) return builtin;
  const model = new DnsRegistryModel(db);
  const existing = await model.getByNormalizedUrl(ownerId, checked.url);
  if (existing) return existing;
  const entry: DnsRegistryEntry = {
    id: generateId(16),
    owner_id: ownerId,
    name: (name || "").trim().slice(0, 64) || defaultDnsName(checked.url),
    url: checked.url,
    normalized_url: checked.url,
    kind: checked.kind,
    account_group: accountGroup || "default",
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
  try {
    await model.insert(entry);
  } catch {
    // Concurrent migration inserted the same URL first; reuse it.
    return model.getByNormalizedUrl(ownerId, checked.url);
  }
  return entry;
}

/**
 * Idempotent legacy migration for one owner: dedupe legacy URLs into the
 * registry, write references into profiles, lift health/quota/telegram
 * policy to group/owner level (first profile wins on conflict), then
 * materialize legacy fields back from the references.
 */
export async function migrateOwnerToRegistry(
  db: D1Database,
  ownerId: string,
  env?: RegistryEnv
): Promise<{ profiles: number; entries: number }> {
  const model = new DnsRegistryModel(db);
  const now = Math.floor(Date.now() / 1000);
  const { results } = await db
    .prepare("SELECT * FROM profiles WHERE owner_id = ? ORDER BY created_at ASC, id ASC")
    .bind(ownerId)
    .all<Profile>();
  const profiles = results || [];
  const existingGroups = new Map((await model.listGroups(ownerId)).map((g) => [g.account_group, g]));
  let telegramLifted = Boolean(await model.getTelegram(ownerId));

  for (const profile of profiles) {
    let settings: ProfileSettings;
    try {
      settings = JSON.parse(profile.settings) as ProfileSettings;
    } catch {
      continue;
    }
    if (readDnsRefs(settings)) {
      await syncProfileFromRefs(db, profile, env);
      continue;
    }
    const dd = settings.domain_decisions || {};
    const teacherIds: string[] = [];
    const disabledTeacherIds: string[] = [];
    const legacyIdToEntryId = new Map<string, string>();
    for (const endpoint of [...(dd.endpoints || [])].sort((a, b) => a.order - b.order)) {
      const entry = await ensureRegistryEntry(db, ownerId, endpoint.url, endpoint.name, endpoint.account_group, now, env);
      if (!entry || entry.kind !== "nextdns") continue;
      legacyIdToEntryId.set(endpoint.id, entry.id);
      if (!teacherIds.includes(entry.id)) teacherIds.push(entry.id);
      if (endpoint.enabled === false && !disabledTeacherIds.includes(entry.id)) {
        disabledTeacherIds.push(entry.id);
      }
    }
    if (!teacherIds.length && dd.classifier_url) {
      const entry = await ensureRegistryEntry(db, ownerId, dd.classifier_url, undefined, "default", now, env);
      if (entry && entry.kind === "nextdns") teacherIds.push(entry.id);
    }

    let upstreamId: string | undefined;
    const upstreamUrl = settings.upstream?.[0];
    if (upstreamUrl) {
      const entry = await ensureRegistryEntry(db, ownerId, upstreamUrl, undefined, "default", now, env);
      if (entry) upstreamId = entry.id;
    }

    // Lift health/quota to the account groups used by this profile's teachers.
    const groupsUsed = new Set<string>();
    for (const endpoint of dd.endpoints || []) groupsUsed.add(endpoint.account_group || "default");
    if (!groupsUsed.size && teacherIds.length) groupsUsed.add("default");
    for (const groupName of groupsUsed) {
      if (existingGroups.has(groupName)) continue;
      if (!dd.health && !dd.quota) continue;
      const group: DnsRegistryGroup = {
        owner_id: ownerId,
        account_group: groupName,
        health_block_domain: dd.health?.expected_block_domain || null,
        health_allow_domain: dd.health?.expected_allow_domain || null,
        primary_interval_sec: dd.health?.primary_interval_sec || 900,
        backup_interval_sec: dd.health?.backup_interval_sec || 3600,
        monthly_budget: dd.quota?.monthly_budget ?? null,
        auto_failover_on_threshold: Boolean(dd.quota?.auto_failover_on_threshold),
        designated_backup_id: dd.quota?.designated_backup_id
          ? legacyIdToEntryId.get(dd.quota.designated_backup_id) || null
          : null,
        alert_threshold: dd.quota?.alert_threshold ?? 0.8,
        updated_at: now
      };
      await model.upsertGroup(group);
      existingGroups.set(groupName, group);
    }

    if (!telegramLifted && dd.telegram && (dd.telegram.enabled || dd.telegram.chat_id)) {
      const secret = await db
        .prepare("SELECT bot_token FROM nextdns_telegram_secrets WHERE profile_id = ?")
        .bind(profile.id)
        .first<{ bot_token: string }>()
        .catch(() => null);
      await model.upsertTelegram(
        ownerId,
        { enabled: Boolean(dd.telegram.enabled), chat_id: dd.telegram.chat_id || "", bot_token: secret?.bot_token || null },
        now
      );
      telegramLifted = true;
    }

    const refs: DnsRefs = {
      teacher_ids: teacherIds,
      disabled_teacher_ids: disabledTeacherIds,
      allow_resolver_ids: [...DEFAULT_ALLOW_RESOLVER_IDS],
      upstream_id: upstreamId
    };
    const withRefs: ProfileSettings = { ...settings, dns_refs: refs };
    await new ProfileModel(db).updateSettings(profile.id, withRefs);
    await syncProfileFromRefs(db, { ...profile, settings: JSON.stringify(withRefs) }, env);
  }

  const entries = await model.listByOwner(ownerId);
  return { profiles: profiles.length, entries: entries.length };
}

/** Validate refs against the profile owner and materialize legacy fields. */
export async function materializeFromRefs(
  db: D1Database,
  ownerId: string,
  settings: ProfileSettings,
  refs: DnsRefs,
  env?: RegistryEnv
): Promise<{ ok: true; settings: ProfileSettings } | { ok: false; error: string }> {
  const validated = await validateDnsRefs(db, ownerId, refs, env);
  if (!validated.ok) return validated;
  const model = new DnsRegistryModel(db);
  const groups = await model.listGroups(ownerId);
  const telegramRow = await model.getTelegram(ownerId);
  const telegram = telegramRow ? { enabled: telegramRow.enabled, chat_id: telegramRow.chat_id } : null;
  const sharedFilterCheck = await resolveSharedFilterCheck(db, ownerId).catch(() => null);
  return {
    ok: true,
    settings: materializeSettings(settings, refs, validated.entries, groups, telegram, sharedFilterCheck)
  };
}

/**
 * After a legacy endpoint edit (old failover/domain-decision APIs), rebuild
 * teacher references from the legacy fields while preserving the profile's
 * allow-resolver and upstream references.
 */
export async function rebuildRefsFromLegacy(db: D1Database, profile: Profile, env?: RegistryEnv): Promise<void> {
  const fresh = await new ProfileModel(db).getById(profile.id);
  if (!fresh) return;
  let settings: ProfileSettings;
  try {
    settings = JSON.parse(fresh.settings) as ProfileSettings;
  } catch {
    return;
  }
  const oldRefs = readDnsRefs(settings);
  const stripped: ProfileSettings = { ...settings };
  delete stripped.dns_refs;
  delete stripped.allow_resolvers;
  await new ProfileModel(db).updateSettings(profile.id, stripped);
  await migrateOwnerToRegistry(db, profile.owner_id, env);
  if (oldRefs && (oldRefs.allow_resolver_ids.length || oldRefs.upstream_id)) {
    const after = await new ProfileModel(db).getById(profile.id);
    if (!after) return;
    let afterSettings: ProfileSettings;
    try {
      afterSettings = JSON.parse(after.settings) as ProfileSettings;
    } catch {
      return;
    }
    const refs = readDnsRefs(afterSettings);
    if (refs) {
      if (oldRefs.allow_resolver_ids.length) refs.allow_resolver_ids = oldRefs.allow_resolver_ids;
      if (oldRefs.upstream_id) refs.upstream_id = oldRefs.upstream_id;
      const materialized = await materializeFromRefs(db, profile.owner_id, afterSettings, refs, env);
      if (materialized.ok) {
        await new ProfileModel(db).updateSettings(profile.id, materialized.settings);
      }
    }
  }
}
