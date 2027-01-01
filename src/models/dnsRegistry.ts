import { D1Database } from "@cloudflare/workers-types";
import type { DnsKind, DnsRegistryEntry } from "../lib/dnsRegistry/core";

interface RegistryRow {
  id: string;
  owner_id: string;
  name: string;
  url: string;
  normalized_url: string;
  kind: string;
  account_group: string;
  enabled: number;
  health_status: string;
  last_check_at: number | null;
  last_success_at: number | null;
  consecutive_failures: number;
  consecutive_successes: number;
  last_reason: string | null;
  check_interval_sec: number | null;
  filter_check_source: string | null;
  filter_check_block_domain: string | null;
  filter_check_allow_domain: string | null;
  filter_check_last_probed: string | null;
  created_at: number;
  updated_at: number;
}

export interface DnsRegistryGroup {
  owner_id: string;
  account_group: string;
  health_block_domain: string | null;
  health_allow_domain: string | null;
  primary_interval_sec: number;
  backup_interval_sec: number;
  monthly_budget: number | null;
  auto_failover_on_threshold: boolean;
  designated_backup_id: string | null;
  alert_threshold: number;
  updated_at: number;
}

/** The account's one shared auto-picked filtering test question. */
export interface SharedFilterCheck {
  owner_id: string;
  block_domain: string | null;
  allow_domain: string | null;
  updated_at: number;
}

export interface DnsRegistryTelegram {
  owner_id: string;
  enabled: boolean;
  chat_id: string;
  has_token: boolean;
  updated_at: number;
}

function toEntry(row: RegistryRow): DnsRegistryEntry {
  return {
    ...row,
    kind: row.kind as DnsKind,
    enabled: row.enabled !== 0,
    check_interval_sec: row.check_interval_sec == null ? null : Number(row.check_interval_sec),
    filter_check_source: row.filter_check_source === "manual" || row.filter_check_source === "auto"
      ? row.filter_check_source
      : null,
    filter_check_block_domain: row.filter_check_block_domain || null,
    filter_check_allow_domain: row.filter_check_allow_domain || null,
    filter_check_last_probed: row.filter_check_last_probed === "block" || row.filter_check_last_probed === "both"
      ? row.filter_check_last_probed
      : null
  };
}

export class DnsRegistryModel {
  constructor(private db: D1Database) {}

  async listByOwner(ownerId: string): Promise<DnsRegistryEntry[]> {
    const { results } = await this.db
      .prepare("SELECT * FROM dns_registry WHERE owner_id = ? ORDER BY created_at ASC, id ASC")
      .bind(ownerId)
      .all<RegistryRow>();
    return (results || []).map(toEntry);
  }

  async getById(ownerId: string, id: string): Promise<DnsRegistryEntry | null> {
    const row = await this.db
      .prepare("SELECT * FROM dns_registry WHERE owner_id = ? AND id = ?")
      .bind(ownerId, id)
      .first<RegistryRow>();
    return row ? toEntry(row) : null;
  }

  async getByNormalizedUrl(ownerId: string, normalizedUrl: string): Promise<DnsRegistryEntry | null> {
    const row = await this.db
      .prepare("SELECT * FROM dns_registry WHERE owner_id = ? AND normalized_url = ?")
      .bind(ownerId, normalizedUrl)
      .first<RegistryRow>();
    return row ? toEntry(row) : null;
  }

  async insert(entry: Omit<DnsRegistryEntry, "builtin">): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO dns_registry
           (id, owner_id, name, url, normalized_url, kind, account_group, enabled,
            health_status, last_check_at, last_success_at, consecutive_failures,
            consecutive_successes, last_reason, check_interval_sec,
            filter_check_source, filter_check_block_domain, filter_check_allow_domain,
            filter_check_last_probed, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .bind(
        entry.id,
        entry.owner_id,
        entry.name,
        entry.url,
        entry.normalized_url,
        entry.kind,
        entry.account_group,
        entry.enabled ? 1 : 0,
        entry.health_status,
        entry.last_check_at,
        entry.last_success_at,
        entry.consecutive_failures,
        entry.consecutive_successes,
        entry.last_reason,
        entry.check_interval_sec ?? null,
        entry.filter_check_source ?? null,
        entry.filter_check_block_domain ?? null,
        entry.filter_check_allow_domain ?? null,
        entry.filter_check_last_probed ?? null,
        entry.created_at,
        entry.updated_at
      )
      .run();
  }

  async update(
    ownerId: string,
    id: string,
    fields: Partial<Pick<DnsRegistryEntry,
      "name" | "account_group" | "enabled" | "check_interval_sec"
      | "url" | "normalized_url" | "kind" | "health_status"
      | "last_check_at" | "last_success_at" | "last_reason"
      | "filter_check_source" | "filter_check_block_domain" | "filter_check_allow_domain"
      | "filter_check_last_probed">>,
    now: number
  ): Promise<boolean> {
    const sets: string[] = ["updated_at = ?"];
    const binds: unknown[] = [now];
    if (fields.name !== undefined) { sets.push("name = ?"); binds.push(fields.name); }
    if (fields.account_group !== undefined) { sets.push("account_group = ?"); binds.push(fields.account_group); }
    if (fields.enabled !== undefined) { sets.push("enabled = ?"); binds.push(fields.enabled ? 1 : 0); }
    if (fields.check_interval_sec !== undefined) { sets.push("check_interval_sec = ?"); binds.push(fields.check_interval_sec); }
    if (fields.url !== undefined) { sets.push("url = ?"); binds.push(fields.url); }
    if (fields.normalized_url !== undefined) { sets.push("normalized_url = ?"); binds.push(fields.normalized_url); }
    if (fields.kind !== undefined) { sets.push("kind = ?"); binds.push(fields.kind); }
    if (fields.health_status !== undefined) { sets.push("health_status = ?"); binds.push(fields.health_status); }
    if (fields.last_check_at !== undefined) { sets.push("last_check_at = ?"); binds.push(fields.last_check_at); }
    if (fields.last_success_at !== undefined) { sets.push("last_success_at = ?"); binds.push(fields.last_success_at); }
    if (fields.last_reason !== undefined) { sets.push("last_reason = ?"); binds.push(fields.last_reason); }
    if (fields.filter_check_source !== undefined) { sets.push("filter_check_source = ?"); binds.push(fields.filter_check_source); }
    if (fields.filter_check_block_domain !== undefined) { sets.push("filter_check_block_domain = ?"); binds.push(fields.filter_check_block_domain); }
    if (fields.filter_check_allow_domain !== undefined) { sets.push("filter_check_allow_domain = ?"); binds.push(fields.filter_check_allow_domain); }
    if (fields.filter_check_last_probed !== undefined) { sets.push("filter_check_last_probed = ?"); binds.push(fields.filter_check_last_probed); }
    binds.push(ownerId, id);
    const res = await this.db
      .prepare(`UPDATE dns_registry SET ${sets.join(", ")} WHERE owner_id = ? AND id = ?`)
      .bind(...binds)
      .run();
    return Number((res as { meta?: { changes?: number } }).meta?.changes || 0) > 0;
  }

  async delete(ownerId: string, id: string): Promise<boolean> {
    const res = await this.db
      .prepare("DELETE FROM dns_registry WHERE owner_id = ? AND id = ?")
      .bind(ownerId, id)
      .run();
    return Number((res as { meta?: { changes?: number } }).meta?.changes || 0) > 0;
  }

  async recordHealth(
    ownerId: string,
    id: string,
    health: {
      status: string;
      last_check_at: number;
      last_success_at: number | null;
      consecutive_failures: number;
      consecutive_successes: number;
      last_reason: string | null;
      filter_check_source?: "manual" | "auto" | null;
      filter_check_block_domain?: string | null;
      filter_check_allow_domain?: string | null;
      filter_check_last_probed?: "block" | "both" | null;
    }
  ): Promise<void> {
    const sets = [
      "health_status = ?", "last_check_at = ?", "last_success_at = ?",
      "consecutive_failures = ?", "consecutive_successes = ?",
      "last_reason = ?", "updated_at = ?"
    ];
    const binds: unknown[] = [
      health.status,
      health.last_check_at,
      health.last_success_at,
      health.consecutive_failures,
      health.consecutive_successes,
      health.last_reason,
      health.last_check_at
    ];
    if (health.filter_check_source !== undefined) {
      sets.push("filter_check_source = ?", "filter_check_block_domain = ?", "filter_check_allow_domain = ?", "filter_check_last_probed = ?");
      binds.push(
        health.filter_check_source,
        health.filter_check_block_domain ?? null,
        health.filter_check_allow_domain ?? null,
        health.filter_check_last_probed ?? null
      );
    }
    binds.push(ownerId, id);
    await this.db
      .prepare(`UPDATE dns_registry SET ${sets.join(", ")} WHERE owner_id = ? AND id = ?`)
      .bind(...binds)
      .run();
  }

  async listGroups(ownerId: string): Promise<DnsRegistryGroup[]> {
    const { results } = await this.db
      .prepare("SELECT * FROM dns_registry_groups WHERE owner_id = ? ORDER BY account_group ASC")
      .bind(ownerId)
      .all<Record<string, unknown>>();
    return (results || []).map((row) => ({
      owner_id: String(row.owner_id),
      account_group: String(row.account_group),
      health_block_domain: (row.health_block_domain as string) || null,
      health_allow_domain: (row.health_allow_domain as string) || null,
      primary_interval_sec: Number(row.primary_interval_sec || 900),
      backup_interval_sec: Number(row.backup_interval_sec || 3600),
      monthly_budget: row.monthly_budget == null ? null : Number(row.monthly_budget),
      auto_failover_on_threshold: Number(row.auto_failover_on_threshold || 0) !== 0,
      designated_backup_id: (row.designated_backup_id as string) || null,
      alert_threshold: Number(row.alert_threshold ?? 0.8),
      updated_at: Number(row.updated_at || 0)
    }));
  }

  async upsertGroup(group: DnsRegistryGroup): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO dns_registry_groups
           (owner_id, account_group, health_block_domain, health_allow_domain,
            primary_interval_sec, backup_interval_sec, monthly_budget,
            auto_failover_on_threshold, designated_backup_id, alert_threshold, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(owner_id, account_group) DO UPDATE SET
           health_block_domain = excluded.health_block_domain,
           health_allow_domain = excluded.health_allow_domain,
           primary_interval_sec = excluded.primary_interval_sec,
           backup_interval_sec = excluded.backup_interval_sec,
           monthly_budget = excluded.monthly_budget,
           auto_failover_on_threshold = excluded.auto_failover_on_threshold,
           designated_backup_id = excluded.designated_backup_id,
           alert_threshold = excluded.alert_threshold,
           updated_at = excluded.updated_at`
      )
      .bind(
        group.owner_id,
        group.account_group,
        group.health_block_domain,
        group.health_allow_domain,
        group.primary_interval_sec,
        group.backup_interval_sec,
        group.monthly_budget,
        group.auto_failover_on_threshold ? 1 : 0,
        group.designated_backup_id,
        group.alert_threshold,
        group.updated_at
      )
      .run();
  }

  async getSharedFilterCheck(ownerId: string): Promise<SharedFilterCheck | null> {
    const row = await this.db
      .prepare("SELECT owner_id, block_domain, allow_domain, updated_at FROM dns_registry_filter_check WHERE owner_id = ?")
      .bind(ownerId)
      .first<{ owner_id: string; block_domain: string | null; allow_domain: string | null; updated_at: number }>()
      .catch(() => null);
    if (!row) return null;
    return {
      owner_id: row.owner_id,
      block_domain: row.block_domain || null,
      allow_domain: row.allow_domain || null,
      updated_at: Number(row.updated_at || 0)
    };
  }

  async upsertSharedFilterCheck(
    ownerId: string,
    blockDomain: string | null,
    allowDomain: string | null,
    now: number
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO dns_registry_filter_check (owner_id, block_domain, allow_domain, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(owner_id) DO UPDATE SET
           block_domain = excluded.block_domain,
           allow_domain = excluded.allow_domain,
           updated_at = excluded.updated_at`
      )
      .bind(ownerId, blockDomain, allowDomain, now)
      .run()
      .catch(() => null);
  }

  async getTelegram(ownerId: string): Promise<DnsRegistryTelegram | null> {
    const row = await this.db
      .prepare("SELECT owner_id, enabled, chat_id, bot_token, updated_at FROM dns_registry_telegram WHERE owner_id = ?")
      .bind(ownerId)
      .first<{ owner_id: string; enabled: number; chat_id: string; bot_token: string | null; updated_at: number }>();
    if (!row) return null;
    return {
      owner_id: row.owner_id,
      enabled: row.enabled !== 0,
      chat_id: row.chat_id || "",
      has_token: Boolean(row.bot_token),
      updated_at: row.updated_at
    };
  }

  async getTelegramToken(ownerId: string): Promise<string | null> {
    const row = await this.db
      .prepare("SELECT bot_token FROM dns_registry_telegram WHERE owner_id = ?")
      .bind(ownerId)
      .first<{ bot_token: string | null }>();
    return row?.bot_token || null;
  }

  async upsertTelegram(
    ownerId: string,
    fields: { enabled: boolean; chat_id: string; bot_token?: string | null },
    now: number
  ): Promise<void> {
    const existing = await this.getTelegramToken(ownerId);
    const token = fields.bot_token === undefined ? existing : fields.bot_token;
    await this.db
      .prepare(
        `INSERT INTO dns_registry_telegram (owner_id, enabled, chat_id, bot_token, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(owner_id) DO UPDATE SET
           enabled = excluded.enabled,
           chat_id = excluded.chat_id,
           bot_token = excluded.bot_token,
           updated_at = excluded.updated_at`
      )
      .bind(ownerId, fields.enabled ? 1 : 0, fields.chat_id, token, now)
      .run();
  }
}
