import { observeDnsPacket } from "./domainDecisions/observe";

// parseDNSAnswer renders an all-zero AAAA as ":", not "::".
const SINKHOLE_ADDRESSES = new Set(["0.0.0.0", "127.0.0.1", ":", "::", "::1"]);

function normalizeToken(value: string): string {
  return value.trim().toLowerCase();
}

function isIpv4(value: string): boolean {
  const parts = value.split(".");
  return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

function isIpv6(value: string): boolean {
  return value.includes(":");
}

function isAddressToken(value: string): boolean {
  return isIpv4(value) || isIpv6(value);
}

/**
 * Live upstream answers have no block flag. A sinkhole or loopback address is a refusal.
 * NXDOMAIN alone is not enough: the name may simply not exist.
 */
export function wireAnswerIsUpstreamRefusal(packet: Uint8Array | null | undefined): boolean {
  const observed = observeDnsPacket(packet);
  if (!observed.ok || observed.truncated) return false;
  const addresses = observed.answers.filter((row) => row.type === "A" || row.type === "AAAA");
  return addresses.length > 0 && addresses.every((row) => SINKHOLE_ADDRESSES.has(normalizeToken(row.data)));
}

/**
 * Historical logs store parsed answer data, not the wire packet.
 * A stored answer is a refusal when it contains at least one address and every address is a sinkhole.
 */
export function storedAnswerIsUpstreamRefusal(answer: string | null | undefined): boolean {
  if (!answer) return false;
  const addresses = answer
    .split(",")
    .map(normalizeToken)
    .filter((token) => token.length > 0 && isAddressToken(token));
  return addresses.length > 0 && addresses.every((token) => SINKHOLE_ADDRESSES.has(token));
}

function strippedAnswerSql(answerColumn: string): string {
  const compacted = `lower(replace(coalesce(${answerColumn}, ''), ' ', ''))`;
  const wrapped = `(',' || ${compacted} || ',')`;
  return `replace(replace(replace(replace(replace(${wrapped}, ',0.0.0.0,', ',,'), ',127.0.0.1,', ',,'), ',::1,', ',,'), ',::,', ',,'), ',:,', ',,')`;
}

/**
 * SQL predicate matching {@link storedAnswerIsUpstreamRefusal} for plaintext log answers.
 */
export function upstreamRefusalSql(answerColumn = "answer"): string {
  const compacted = `lower(replace(coalesce(${answerColumn}, ''), ' ', ''))`;
  const wrapped = `(',' || ${compacted} || ',')`;
  const stripped = strippedAnswerSql(answerColumn);
  return `(
    ${answerColumn} IS NOT NULL AND trim(${answerColumn}) != ''
    AND (
      instr(${wrapped}, ',0.0.0.0,') > 0
      OR instr(${wrapped}, ',127.0.0.1,') > 0
      OR instr(${wrapped}, ',:,') > 0
      OR instr(${wrapped}, ',::,') > 0
      OR instr(${wrapped}, ',::1,') > 0
    )
    AND ${stripped} NOT GLOB '*[0-9].[0-9]*.[0-9]*.[0-9]*'
    AND instr(${stripped}, ':') = 0
  )`;
}

export function effectiveLogActionSql(actionColumn = "action", answerColumn = "answer"): string {
  return `CASE WHEN ${actionColumn} = 'PASS' AND ${upstreamRefusalSql(answerColumn)} THEN 'BLOCK' ELSE ${actionColumn} END`;
}

export function blockedLogSql(actionColumn = "action", answerColumn = "answer"): string {
  return `(${actionColumn} IN ('BLOCK', 'REDIRECT') OR (${actionColumn} = 'PASS' AND ${upstreamRefusalSql(answerColumn)}))`;
}

export function allowedLogSql(actionColumn = "action", answerColumn = "answer"): string {
  return `(${actionColumn} = 'PASS' AND NOT ${upstreamRefusalSql(answerColumn)})`;
}
