import { D1Database } from "@cloudflare/workers-types";
import type { NextDnsHealthStatus } from "../lib/nextdnsFailover/constants";

export interface EndpointHealthRow {
  profile_id: string;
  endpoint_id: string;
  classifier_fp: string;
  status: NextDnsHealthStatus;
  last_check_at: number | null;
  last_success_at: number | null;
  consecutive_failures: number;
  consecutive_successes: number;
  last_reason: string | null;
  updated_at: number;
}

export interface FailoverStateRow {
  profile_id: string;
  active_endpoint_id: string | null;
  previous_endpoint_id: string | null;
  switched_at: number | null;
  recovery_successes: number;
  last_reason: string | null;
  updated_at: number;
}

export interface TelegramOutboxRow {
  id: number;
  profile_id: string;
  dedup_key: string;
  message: string;
  attempts: number;
  next_attempt_at: number;
  created_at: number;
  last_error: string | null;
}

export class NextDnsFailoverModel {
  constructor(private db: D1Database) {}

  async getHealth(profileId: string, endpointId: string): Promise<EndpointHealthRow | null> {
    return this.db
      .prepare(
        "SELECT profile_id, endpoint_id, classifier_fp, status, last_check_at, last_success_at, consecutive_failures, consecutive_successes, last_reason, updated_at FROM nextdns_endpoint_health WHERE profile_id = ? AND endpoint_id = ?"
      )
      .bind(profileId, endpointId)
      .first<EndpointHealthRow>();
  }

  async listHealth(profileId: string): Promise<EndpointHealthRow[]> {
    const { results } = await this.db
      .prepare(
        "SELECT profile_id, endpoint_id, classifier_fp, status, last_check_at, last_success_at, consecutive_failures, consecutive_successes, last_reason, updated_at FROM nextdns_endpoint_health WHERE profile_id = ?"
      )
      .bind(profileId)
      .all<EndpointHealthRow>();
    return results || [];
  }

  async upsertHealth(row: EndpointHealthRow): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO nextdns_endpoint_health (
           profile_id, endpoint_id, classifier_fp, status, last_check_at, last_success_at,
           consecutive_failures, consecutive_successes, last_reason, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(profile_id, endpoint_id) DO UPDATE SET
           classifier_fp = excluded.classifier_fp,
           status = excluded.status,
           last_check_at = excluded.last_check_at,
           last_success_at = excluded.last_success_at,
           consecutive_failures = excluded.consecutive_failures,
           consecutive_successes = excluded.consecutive_successes,
           last_reason = excluded.last_reason,
           updated_at = excluded.updated_at`
      )
      .bind(
        row.profile_id,
        row.endpoint_id,
        row.classifier_fp,
        row.status,
        row.last_check_at,
        row.last_success_at,
        row.consecutive_failures,
        row.consecutive_successes,
        row.last_reason,
        row.updated_at
      )
      .run();
  }

  async getFailoverState(profileId: string): Promise<FailoverStateRow | null> {
    return this.db
      .prepare(
        "SELECT profile_id, active_endpoint_id, previous_endpoint_id, switched_at, recovery_successes, last_reason, updated_at FROM nextdns_failover_state WHERE profile_id = ?"
      )
      .bind(profileId)
      .first<FailoverStateRow>();
  }

  async upsertFailoverState(row: FailoverStateRow): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO nextdns_failover_state (
           profile_id, active_endpoint_id, previous_endpoint_id, switched_at, recovery_successes, last_reason, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(profile_id) DO UPDATE SET
           active_endpoint_id = excluded.active_endpoint_id,
           previous_endpoint_id = excluded.previous_endpoint_id,
           switched_at = excluded.switched_at,
           recovery_successes = excluded.recovery_successes,
           last_reason = excluded.last_reason,
           updated_at = excluded.updated_at`
      )
      .bind(
        row.profile_id,
        row.active_endpoint_id,
        row.previous_endpoint_id,
        row.switched_at,
        row.recovery_successes,
        row.last_reason,
        row.updated_at
      )
      .run();
  }

  async acquireLock(lockKey: string, owner: string, now: number, ttlSec: number): Promise<boolean> {
    await this.db
      .prepare(
        `INSERT INTO nextdns_job_locks (lock_key, owner, expires_at) VALUES (?, ?, ?)
         ON CONFLICT(lock_key) DO UPDATE SET owner = excluded.owner, expires_at = excluded.expires_at
         WHERE nextdns_job_locks.expires_at < ?`
      )
      .bind(lockKey, owner, now + ttlSec, now)
      .run();
    const row = await this.db
      .prepare("SELECT owner, expires_at FROM nextdns_job_locks WHERE lock_key = ?")
      .bind(lockKey)
      .first<{ owner: string; expires_at: number }>();
    return Boolean(row && row.owner === owner && row.expires_at >= now);
  }

  async releaseLock(lockKey: string, owner: string): Promise<void> {
    await this.db
      .prepare("DELETE FROM nextdns_job_locks WHERE lock_key = ? AND owner = ?")
      .bind(lockKey, owner)
      .run();
  }

  async getTelegramToken(profileId: string): Promise<string | null> {
    const row = await this.db
      .prepare("SELECT bot_token FROM nextdns_telegram_secrets WHERE profile_id = ?")
      .bind(profileId)
      .first<{ bot_token: string }>();
    return row?.bot_token || null;
  }

  async setTelegramToken(profileId: string, token: string): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    await this.db
      .prepare(
        `INSERT INTO nextdns_telegram_secrets (profile_id, bot_token, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(profile_id) DO UPDATE SET bot_token = excluded.bot_token, updated_at = excluded.updated_at`
      )
      .bind(profileId, token, now)
      .run();
  }

  async clearTelegramToken(profileId: string): Promise<void> {
    await this.db.prepare("DELETE FROM nextdns_telegram_secrets WHERE profile_id = ?").bind(profileId).run();
  }

  async hasTelegramToken(profileId: string): Promise<boolean> {
    const row = await this.db
      .prepare("SELECT 1 AS ok FROM nextdns_telegram_secrets WHERE profile_id = ?")
      .bind(profileId)
      .first<{ ok: number }>();
    return Boolean(row);
  }

  async wasAlertSent(profileId: string, dedupKey: string): Promise<boolean> {
    const row = await this.db
      .prepare("SELECT 1 AS ok FROM nextdns_alert_dedup WHERE profile_id = ? AND dedup_key = ?")
      .bind(profileId, dedupKey)
      .first<{ ok: number }>();
    return Boolean(row);
  }

  async markAlertSent(profileId: string, dedupKey: string, sentAt: number): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO nextdns_alert_dedup (profile_id, dedup_key, sent_at) VALUES (?, ?, ?)
         ON CONFLICT(profile_id, dedup_key) DO UPDATE SET sent_at = excluded.sent_at`
      )
      .bind(profileId, dedupKey, sentAt)
      .run();
  }

  async enqueueTelegram(profileId: string, dedupKey: string, message: string, now: number): Promise<boolean> {
    if (await this.wasAlertSent(profileId, dedupKey)) return false;
    const pending = await this.db
      .prepare("SELECT 1 AS ok FROM nextdns_telegram_outbox WHERE profile_id = ? AND dedup_key = ?")
      .bind(profileId, dedupKey)
      .first<{ ok: number }>();
    if (pending) return false;
    await this.db
      .prepare(
        `INSERT INTO nextdns_telegram_outbox (profile_id, dedup_key, message, attempts, next_attempt_at, created_at)
         VALUES (?, ?, ?, 0, ?, ?)`
      )
      .bind(profileId, dedupKey, message, now, now)
      .run();
    return true;
  }

  async listDueTelegram(now: number, limit = 20): Promise<TelegramOutboxRow[]> {
    const { results } = await this.db
      .prepare(
        "SELECT id, profile_id, dedup_key, message, attempts, next_attempt_at, created_at, last_error FROM nextdns_telegram_outbox WHERE next_attempt_at <= ? ORDER BY id ASC LIMIT ?"
      )
      .bind(now, limit)
      .all<TelegramOutboxRow>();
    return results || [];
  }

  async markTelegramAttempt(id: number, attempts: number, nextAttemptAt: number, lastError: string | null): Promise<void> {
    await this.db
      .prepare("UPDATE nextdns_telegram_outbox SET attempts = ?, next_attempt_at = ?, last_error = ? WHERE id = ?")
      .bind(attempts, nextAttemptAt, lastError, id)
      .run();
  }

  async deleteTelegramOutbox(id: number): Promise<void> {
    await this.db.prepare("DELETE FROM nextdns_telegram_outbox WHERE id = ?").bind(id).run();
  }
}
