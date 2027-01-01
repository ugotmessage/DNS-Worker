import type { LogEntry } from "../types";

const SINKHOLE_ADDRESSES = new Set(["0.0.0.0", "127.0.0.1", ":", "::", "::1"]);

function storedAnswerIsUpstreamRefusal(answer: string | null | undefined): boolean {
  if (!answer) return false;
  const addresses = answer
    .split(",")
    .map((token) => token.trim().toLowerCase())
    .filter((token) => token.length > 0 && (token.includes(":") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(token)));
  return addresses.length > 0 && addresses.every((token) => SINKHOLE_ADDRESSES.has(token));
}

/** Match the server read path: cached refusals stay local, and sinkhole PASS rows display as BLOCK. */
export function normalizeWebLogHandling<T extends Pick<LogEntry, "action" | "reason" | "answer" | "decision_source">>(log: T): T {
  const next = { ...log };
  if (!next.decision_source) {
    if (next.reason === "Memory Cache") next.decision_source = "local";
    else if (next.reason === "Upstream Block") next.decision_source = "nextdns";
  }
  if (String(next.action || "").toUpperCase() === "PASS" && storedAnswerIsUpstreamRefusal(next.answer)) {
    next.action = "BLOCK";
    if (!next.reason || next.reason === "Memory Cache") next.reason = "Upstream Block";
  }
  return next;
}

export function normalizeWebLogBatch<T extends Pick<LogEntry, "action" | "reason" | "answer" | "decision_source">>(logs: T[]): T[] {
  return logs.map((log) => normalizeWebLogHandling(log));
}
