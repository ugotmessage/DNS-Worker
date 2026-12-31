import { parseDNSAnswer } from "../../utils/dns";

export type ProbeReliability = "high" | "low" | "none";

export interface DnsObservation {
  ok: boolean;
  transportError: boolean;
  rcode: number | null;
  answers: Array<{ type: string; data: string }>;
  truncated: boolean;
}

export function emptyObservation(transportError = true): DnsObservation {
  return {
    ok: false,
    transportError,
    rcode: null,
    answers: [],
    truncated: false
  };
}

export function observeDnsPacket(packet: Uint8Array | null | undefined): DnsObservation {
  if (!packet || packet.length < 12) {
    return emptyObservation(true);
  }
  const flags1 = packet[2];
  const flags2 = packet[3];
  const truncated = (flags1 & 0x02) !== 0;
  const rcode = flags2 & 0x0f;
  const parsed = parseDNSAnswer(packet);
  return {
    ok: true,
    transportError: false,
    rcode,
    answers: parsed.map((row) => ({ type: row.type, data: String(row.data || "").toLowerCase() })),
    truncated
  };
}

function isNullOrSinkhole(type: string, data: string): boolean {
  if (type === "A") {
    return data === "0.0.0.0" || data === "127.0.0.1";
  }
  if (type === "AAAA") {
    const compact = data.replace(/:/g, "");
    return data === "::" || data === "::1" || compact === "00000000000000000000000000000000" || compact === "00000000000000000000000000000001";
  }
  return false;
}

function isPublicAddress(type: string, data: string): boolean {
  if (type !== "A" && type !== "AAAA") return false;
  if (isNullOrSinkhole(type, data)) return false;
  if (type === "A") {
    const parts = data.split(".").map((p) => Number(p));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
    if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) return false;
    if (parts[0] === 192 && parts[1] === 168) return false;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return false;
    if (parts[0] === 169 && parts[1] === 254) return false;
    return true;
  }
  if (data.startsWith("fc") || data.startsWith("fd") || data.startsWith("fe80:")) return false;
  return data.includes(":");
}

export function observationHasPublicAddress(obs: DnsObservation): boolean {
  return obs.answers.some((row) => isPublicAddress(row.type, row.data));
}

export function observationIsSinkhole(obs: DnsObservation): boolean {
  const addresses = obs.answers.filter((row) => row.type === "A" || row.type === "AAAA");
  return addresses.length > 0 && addresses.every((row) => isNullOrSinkhole(row.type, row.data));
}

export function observationIsNxdomain(obs: DnsObservation): boolean {
  return obs.ok && obs.rcode === 3;
}

export function observationIsNodata(obs: DnsObservation): boolean {
  if (!obs.ok || obs.rcode !== 0) return false;
  return !obs.answers.some((row) => row.type === "A" || row.type === "AAAA" || row.type === "CNAME");
}

export function observationIsAmbiguousFailure(obs: DnsObservation): boolean {
  if (!obs.ok || obs.transportError || obs.truncated) return true;
  if (obs.rcode === null) return true;
  // SERVFAIL, NOTIMP, REFUSED without a comparable ordinary answer, etc.
  if (obs.rcode !== 0 && obs.rcode !== 3) return true;
  return false;
}
