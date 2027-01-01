import { D1Database } from "@cloudflare/workers-types";
import { safeFetch, safeFetchRuntime } from "../../utils/safeFetch";
import { NextDnsFailoverModel } from "../../models/nextdnsFailover";
import { TELEGRAM_MAX_ATTEMPTS, TELEGRAM_MAX_MESSAGE_LEN, TELEGRAM_RETRY_BASE_SEC } from "./constants";
import { failoverNowSec } from "./clock";
import { redactSecrets, telegramApiUrl } from "./hosts";

export type TelegramTransport = (url: string, body: string) => Promise<{ ok: boolean; status: number }>;

let transportOverride: TelegramTransport | null = null;

export function setTelegramTransportForTests(transport: TelegramTransport | null): void {
  transportOverride = transport;
}

function clipMessage(message: string): string {
  const redacted = redactSecrets(message);
  return redacted.length > TELEGRAM_MAX_MESSAGE_LEN ? redacted.slice(0, TELEGRAM_MAX_MESSAGE_LEN) : redacted;
}

async function postTelegram(url: string, body: string): Promise<{ ok: boolean; status: number }> {
  if (transportOverride) return transportOverride(url, body);
  const response = await (safeFetchRuntime.fetch || safeFetch)(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
    maxBytes: 16_384
  });
  return { ok: response.ok, status: response.status };
}

export async function sendTelegramNow(opts: {
  token: string;
  chatId: string;
  message: string;
}): Promise<{ ok: boolean; error?: string }> {
  const built = telegramApiUrl(opts.token, "sendMessage");
  if (!built.ok) return { ok: false, error: built.error };
  const text = clipMessage(opts.message);
  if (!text) return { ok: false, error: "empty_message" };
  try {
    const result = await postTelegram(built.url, JSON.stringify({
      chat_id: opts.chatId,
      text,
      disable_web_page_preview: true
    }));
    if (!result.ok) return { ok: false, error: `telegram_http_${result.status}` };
    return { ok: true };
  } catch {
    return { ok: false, error: "telegram_send_failed" };
  }
}

export async function queueTelegramAlert(opts: {
  db: D1Database;
  profileId: string;
  dedupKey: string;
  message: string;
}): Promise<boolean> {
  const model = new NextDnsFailoverModel(opts.db);
  return model.enqueueTelegram(opts.profileId, opts.dedupKey, clipMessage(opts.message), failoverNowSec());
}

export async function flushTelegramOutbox(db: D1Database, profileId?: string): Promise<void> {
  const model = new NextDnsFailoverModel(db);
  const now = failoverNowSec();
  const due = await model.listDueTelegram(now, 20);
  for (const row of due) {
    if (profileId && row.profile_id !== profileId) continue;
    // Owner-level registry Telegram is the source of truth; per-profile
    // token/chat remain as legacy fallback for unmigrated profiles.
    const ownerTelegram = await readOwnerTelegram(db, row.profile_id);
    const token = ownerTelegram?.token || await model.getTelegramToken(row.profile_id);
    const chatId = ownerTelegram?.chatId || await readChatId(db, row.profile_id);
    if (!token || !chatId) {
      await model.markTelegramAttempt(row.id, row.attempts + 1, now + TELEGRAM_RETRY_BASE_SEC, "telegram_not_configured");
      continue;
    }
    const sent = await sendTelegramNow({ token, chatId, message: row.message });
    if (sent.ok) {
      await model.markAlertSent(row.profile_id, row.dedup_key, now);
      await model.deleteTelegramOutbox(row.id);
      continue;
    }
    const attempts = row.attempts + 1;
    if (attempts >= TELEGRAM_MAX_ATTEMPTS) {
      await model.deleteTelegramOutbox(row.id);
      continue;
    }
    const delay = TELEGRAM_RETRY_BASE_SEC * attempts;
    await model.markTelegramAttempt(row.id, attempts, now + delay, sent.error || "telegram_send_failed");
  }
}

async function readChatId(db: D1Database, profileId: string): Promise<string> {
  try {
    const row = await db.prepare("SELECT settings FROM profiles WHERE id = ?").bind(profileId).first<{ settings: string }>();
    if (!row?.settings) return "";
    const settings = JSON.parse(row.settings) as { domain_decisions?: { telegram?: { chat_id?: string; enabled?: boolean } } };
    const telegram = settings?.domain_decisions?.telegram;
    if (!telegram?.enabled) return "";
    return typeof telegram.chat_id === "string" ? telegram.chat_id.trim() : "";
  } catch {
    return "";
  }
}

async function readOwnerTelegram(
  db: D1Database,
  profileId: string
): Promise<{ token: string; chatId: string } | null> {
  try {
    const row = await db.prepare(
      `SELECT t.enabled, t.chat_id, t.bot_token
         FROM dns_registry_telegram t
         JOIN profiles p ON p.owner_id = t.owner_id
        WHERE p.id = ?`
    ).bind(profileId).first<{ enabled: number; chat_id: string; bot_token: string | null }>();
    if (!row || row.enabled === 0 || !row.bot_token || !row.chat_id) return null;
    return { token: row.bot_token, chatId: row.chat_id };
  } catch {
    return null;
  }
}
