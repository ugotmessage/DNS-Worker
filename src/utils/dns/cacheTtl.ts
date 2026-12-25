import { decodeName } from "./decoder";

const OPT_TYPE = 41;
const SOA_TYPE = 6;
const TTL_HIGH_BIT = 0x80000000;

/** Read unsigned 16-bit big-endian value. */
function readUint16(buf: Uint8Array, offset: number): number {
  return (buf[offset] << 8) | buf[offset + 1];
}

/** Read unsigned 32-bit big-endian value. */
function readUint32(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset] << 24) |
      (buf[offset + 1] << 16) |
      (buf[offset + 2] << 8) |
      buf[offset + 3]) >>>
    0
  );
}

/** Write unsigned 32-bit big-endian value. */
function writeUint32(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = (value >>> 24) & 0xff;
  buf[offset + 1] = (value >>> 16) & 0xff;
  buf[offset + 2] = (value >>> 8) & 0xff;
  buf[offset + 3] = value & 0xff;
}

/**
 * Effective DNS TTL per RFC 2181: high-bit values are treated as zero.
 * Never treats a zero or high-bit TTL as a positive lifetime.
 */
function effectiveTtl(rawTtl: number): number {
  if (rawTtl === 0 || rawTtl >= TTL_HIGH_BIT) return 0;
  return rawTtl;
}

/**
 * Parse SOA RDATA: compressed MNAME + RNAME, then exactly 20 fixed bytes.
 * Returns SOA MINIMUM, or null if malformed.
 */
function parseSoaMinimum(
  packet: Uint8Array,
  rdataOffset: number,
  rdLength: number
): number | null {
  const rdataEnd = rdataOffset + rdLength;
  if (rdataEnd > packet.length) return null;

  const mname = decodeName(packet, rdataOffset);
  if (mname.read === 0) return null;
  let pos = rdataOffset + mname.read;
  if (pos > rdataEnd) return null;

  const rname = decodeName(packet, pos);
  if (rname.read === 0) return null;
  pos += rname.read;
  if (pos > rdataEnd) return null;

  // SERIAL/REFRESH/RETRY/EXPIRE/MINIMUM = exactly 20 octets after the names
  if (pos + 20 !== rdataEnd) return null;

  return readUint32(packet, pos + 16);
}

interface ParsedRr {
  type: number;
  ttl: number;
  /** True when this RR sits in the authority (NS) section. */
  inAuthority: boolean;
  soaMinimum: number | null;
}

/**
 * Walk question + all RR sections. Returns null when the packet is unsafe,
 * truncated, or not fully consumed.
 */
function parseAllRecords(packet: Uint8Array): {
  rcode: number;
  anCount: number;
  records: ParsedRr[];
} | null {
  if (packet.length < 12 || packet.length > 65535) return null;

  const flags = packet[2];
  const flags2 = packet[3];
  const qr = (flags & 0x80) !== 0;
  const opcode = (flags >> 3) & 0x0f;
  const tc = (flags & 0x02) !== 0;
  const rcode = flags2 & 0x0f;

  const qdCount = readUint16(packet, 4);
  const anCount = readUint16(packet, 6);
  const nsCount = readUint16(packet, 8);
  const arCount = readUint16(packet, 10);

  // Cacheable responses only: QR=1, TC=0, OPCODE=0, QD=1, RCODE 0 or 3
  if (!qr || tc || opcode !== 0 || qdCount !== 1) return null;
  if (rcode !== 0 && rcode !== 3) return null;

  let offset = 12;

  // Question
  const qname = decodeName(packet, offset);
  if (qname.read === 0 || qname.name.length > 253) return null;
  offset += qname.read;
  if (offset + 4 > packet.length) return null;
  offset += 4; // QTYPE + QCLASS

  const records: ParsedRr[] = [];
  const sections: Array<{ count: number; inAuthority: boolean }> = [
    { count: anCount, inAuthority: false },
    { count: nsCount, inAuthority: true },
    { count: arCount, inAuthority: false }
  ];

  for (const section of sections) {
    for (let i = 0; i < section.count; i++) {
      if (offset >= packet.length) return null;

      const name = decodeName(packet, offset);
      if (name.read === 0 || name.name.length > 253) return null;
      offset += name.read;

      // TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2)
      if (offset + 10 > packet.length) return null;

      const type = readUint16(packet, offset);
      const ttl = readUint32(packet, offset + 4);
      const rdLength = readUint16(packet, offset + 8);
      offset += 10;

      if (offset + rdLength > packet.length) return null;

      let soaMinimum: number | null = null;
      if (type === SOA_TYPE) {
        soaMinimum = parseSoaMinimum(packet, offset, rdLength);
        if (soaMinimum === null) return null;
      }

      records.push({
        type,
        ttl,
        inAuthority: section.inAuthority,
        soaMinimum
      });

      offset += rdLength;
    }
  }

  // Prefer reject trailing bytes — entire packet must be consumed
  if (offset !== packet.length) return null;

  return { rcode, anCount, records };
}

/**
 * Conservative DNS answer-cache lifetime in seconds.
 *
 * Returns 0 for unsafe, uncacheable, malformed, truncated, or non-cacheable RCODE
 * packets. Positive answers use the minimum effective TTL across all non-OPT RRs
 * (answer, authority, and additional). NXDOMAIN and NOERROR/NODATA require an
 * authority SOA and use min(SOA TTL, SOA MINIMUM) per RFC 2308, also minimized
 * with any other non-OPT RR TTLs.
 */
export function getDnsCacheLifetime(packet: Uint8Array): number {
  const parsed = parseAllRecords(packet);
  if (!parsed) return 0;

  const { rcode, anCount, records } = parsed;
  const isNegative = rcode === 3 || anCount === 0;

  let minLifetime = Number.POSITIVE_INFINITY;
  let sawAuthoritySoa = false;
  let soaNegativeTtl = Number.POSITIVE_INFINITY;

  for (const rr of records) {
    if (rr.type === OPT_TYPE) continue;

    const ttl = effectiveTtl(rr.ttl);

    if (isNegative && rr.type === SOA_TYPE && rr.inAuthority) {
      sawAuthoritySoa = true;
      // soaMinimum was validated during parse
      const minimum = effectiveTtl(rr.soaMinimum!);
      soaNegativeTtl = Math.min(soaNegativeTtl, ttl, minimum);
    }

    minLifetime = Math.min(minLifetime, ttl);
  }

  if (isNegative) {
    if (!sawAuthoritySoa) return 0;
    minLifetime = Math.min(minLifetime, soaNegativeTtl);
  }

  if (!Number.isFinite(minLifetime)) return 0;
  return Math.max(0, minLifetime);
}

/**
 * Return a copy of `packet` with each non-OPT RR TTL reduced by
 * ceil(elapsedSeconds), with an optional TTL cap, and never below 0.
 * Cache residency expiry is separate from individual wire TTLs.
 * Negative SOA TTLs start at min(SOA TTL, SOA MINIMUM) per RFC 2308.
 * OPT (type 41) TTL / extended RCODE / flags are never modified.
 * High-bit and zero TTLs are treated as 0 (never extended).
 */
export function ageDnsPacketTtls(
  packet: Uint8Array,
  elapsedSeconds: number,
  maxRemainingSeconds: number = Number.POSITIVE_INFINITY
): Uint8Array {
  const out = new Uint8Array(packet);

  const elapsedRaw = Number(elapsedSeconds);
  const maxRaw = Number(maxRemainingSeconds);
  const elapsed = Number.isFinite(elapsedRaw)
    ? Math.max(0, Math.ceil(elapsedRaw))
    : 0;
  const maxRemaining = maxRaw === Number.POSITIVE_INFINITY ? maxRaw : Number.isFinite(maxRaw)
    ? Math.max(0, Math.floor(maxRaw))
    : 0;

  if (out.length < 12) return out;

  const qdCount = readUint16(out, 4);
  const anCount = readUint16(out, 6);
  const nsCount = readUint16(out, 8);
  const arCount = readUint16(out, 10);
  const rrTotal = anCount + nsCount + arCount;

  let offset = 12;

  for (let i = 0; i < qdCount; i++) {
    if (offset >= out.length) return out;
    const { read } = decodeName(out, offset);
    if (read === 0) return out;
    offset += read + 4;
    if (offset > out.length) return out;
  }

  for (let i = 0; i < rrTotal; i++) {
    if (offset >= out.length) return out;
    const { read } = decodeName(out, offset);
    if (read === 0) return out;
    offset += read;

    if (offset + 10 > out.length) return out;

    const type = readUint16(out, offset);
    const rdLength = readUint16(out, offset + 8);
    if (offset + 10 + rdLength > out.length) return out;

    if (type !== OPT_TYPE) {
      const rawTtl = readUint32(out, offset + 4);
      let base = effectiveTtl(rawTtl);
      const negative = (out[3] & 15) === 3 || anCount === 0;
      if (negative && type === SOA_TYPE && i >= anCount && i < anCount + nsCount) {
        const minimum = parseSoaMinimum(out, offset + 10, rdLength);
        base = minimum === null ? 0 : Math.min(base, effectiveTtl(minimum));
      }
      const aged = Math.max(0, Math.min(maxRemaining, base - elapsed));
      writeUint32(out, offset + 4, aged);
    }

    offset += 10 + rdLength;
  }

  return out;
}
