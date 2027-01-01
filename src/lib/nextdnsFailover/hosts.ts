import { isSafeUrl } from "../../utils/validator";
import { normalizeNextDnsUrl } from "../nextdnsQuota";
import { NEXTDNS_PINNED_HOST_SUFFIX, NEXTDNS_PINNED_HOSTS, TELEGRAM_PINNED_HOST } from "./constants";

export function isPinnedNextDnsHost(hostname: string): boolean {
  const host = hostname.replace(/\.+$/, "").toLowerCase();
  return NEXTDNS_PINNED_HOSTS.includes(host as (typeof NEXTDNS_PINNED_HOSTS)[number])
    || host.endsWith(NEXTDNS_PINNED_HOST_SUFFIX);
}

export function validatePinnedNextDnsUrl(raw: unknown): { ok: true; url: string } | { ok: false; error: string } {
  if (typeof raw !== "string" || !raw.trim()) {
    return { ok: false, error: "invalid_nextdns_url" };
  }
  const normalized = normalizeNextDnsUrl(raw.trim());
  if (!normalized) {
    return { ok: false, error: "nextdns_host_required" };
  }
  try {
    const parsed = new URL(normalized);
    if (parsed.protocol !== "https:") {
      return { ok: false, error: "nextdns_https_required" };
    }
    if (parsed.username || parsed.password) {
      return { ok: false, error: "unsafe_nextdns_url" };
    }
    if (!isPinnedNextDnsHost(parsed.hostname)) {
      return { ok: false, error: "nextdns_host_required" };
    }
  } catch {
    return { ok: false, error: "invalid_nextdns_url" };
  }
  if (!isSafeUrl(normalized)) {
    return { ok: false, error: "unsafe_nextdns_url" };
  }
  return { ok: true, url: normalized };
}

export function telegramApiUrl(botToken: string, method: string): { ok: true; url: string } | { ok: false; error: string } {
  const token = String(botToken || "").trim();
  if (!token || token.length > 200 || /[^A-Za-z0-9:_-]/.test(token)) {
    return { ok: false, error: "invalid_telegram_token" };
  }
  const safeMethod = String(method || "").trim();
  if (!/^[A-Za-z][A-Za-z0-9]+$/.test(safeMethod)) {
    return { ok: false, error: "invalid_telegram_method" };
  }
  const url = `https://${TELEGRAM_PINNED_HOST}/bot${token}/${safeMethod}`;
  try {
    const parsed = new URL(url);
    if (parsed.hostname !== TELEGRAM_PINNED_HOST || parsed.protocol !== "https:") {
      return { ok: false, error: "telegram_host_required" };
    }
  } catch {
    return { ok: false, error: "invalid_telegram_url" };
  }
  if (!isSafeUrl(`https://${TELEGRAM_PINNED_HOST}/`)) {
    return { ok: false, error: "unsafe_telegram_url" };
  }
  return { ok: true, url };
}

export function redactSecrets(text: string, extras: string[] = []): string {
  let out = String(text || "");
  for (const extra of extras) {
    if (extra) out = out.split(extra).join("[redacted]");
  }
  out = out.replace(/https:\/\/(?:[a-z0-9-]+\.)*dns\.nextdns\.io\/[^\s]+/gi, "[endpoint]");
  out = out.replace(/https:\/\/api\.telegram\.org\/bot[^/\s]+/gi, "https://api.telegram.org/bot[redacted]");
  out = out.replace(/\b\d{6,}:[A-Za-z0-9_-]{20,}\b/g, "[redacted]");
  return out;
}
