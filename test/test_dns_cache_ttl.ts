/// <reference types="node" />
import assert from "node:assert";
import {
  getDnsCacheLifetime,
  ageDnsPacketTtls
} from "../src/utils/dns/cacheTtl";

/** Encode an uncompressed DNS name (synthetic labels only). */
function encodeName(name: string): number[] {
  const normalized = name.replace(/\.+$/, "");
  const labels = normalized ? normalized.split(".") : [];
  const bytes: number[] = [];
  for (const label of labels) {
    bytes.push(label.length);
    for (let i = 0; i < label.length; i++) bytes.push(label.charCodeAt(i));
  }
  bytes.push(0);
  return bytes;
}

/** Compression pointer to absolute offset. */
function pointerTo(offset: number): number[] {
  return [0xc0 | ((offset >> 8) & 0x3f), offset & 0xff];
}

function u16(n: number): number[] {
  return [(n >> 8) & 0xff, n & 0xff];
}

function u32(n: number): number[] {
  return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
}

interface RrSpec {
  /** Owner name bytes (labels and/or pointer). */
  nameBytes: number[];
  type: number;
  class?: number;
  ttl: number;
  rdata: number[];
}

function buildPacket(opts: {
  id?: number;
  flags?: number; // bytes [2]<<8|[3]
  qd: { nameBytes: number[]; qtype?: number; qclass?: number };
  answers?: RrSpec[];
  authority?: RrSpec[];
  additional?: RrSpec[];
}): Uint8Array {
  const answers = opts.answers ?? [];
  const authority = opts.authority ?? [];
  const additional = opts.additional ?? [];
  const flags = opts.flags ?? 0x8180; // QR=1, RD=1, RA=1, RCODE=0

  const body: number[] = [];
  body.push(...opts.qd.nameBytes);
  body.push(...u16(opts.qd.qtype ?? 1));
  body.push(...u16(opts.qd.qclass ?? 1));

  const emitRr = (rr: RrSpec) => {
    body.push(...rr.nameBytes);
    body.push(...u16(rr.type));
    body.push(...u16(rr.class ?? 1));
    body.push(...u32(rr.ttl >>> 0));
    body.push(...u16(rr.rdata.length));
    body.push(...rr.rdata);
  };

  for (const rr of answers) emitRr(rr);
  for (const rr of authority) emitRr(rr);
  for (const rr of additional) emitRr(rr);

  const header = [
    ...u16(opts.id ?? 0x1234),
    (flags >> 8) & 0xff,
    flags & 0xff,
    ...u16(1),
    ...u16(answers.length),
    ...u16(authority.length),
    ...u16(additional.length)
  ];

  return new Uint8Array([...header, ...body]);
}

/** Synthetic A RDATA. */
function aRdata(a: number, b: number, c: number, d: number): number[] {
  return [a, b, c, d];
}

/** Build SOA RDATA with uncompressed MNAME/RNAME and fixed 20-byte trailer. */
function soaRdata(
  mname: string,
  rname: string,
  minimum: number,
  extras?: { serial?: number; refresh?: number; retry?: number; expire?: number }
): number[] {
  return [
    ...encodeName(mname),
    ...encodeName(rname),
    ...u32(extras?.serial ?? 1),
    ...u32(extras?.refresh ?? 3600),
    ...u32(extras?.retry ?? 600),
    ...u32(extras?.expire ?? 86400),
    ...u32(minimum >>> 0)
  ];
}

/** OPT RR with DO bit set in TTL flags (extended RCODE/flags field). */
function optRr(udpSize = 1232, ttlFlags = 0x00008000): RrSpec {
  return {
    nameBytes: [0], // root
    type: 41,
    class: udpSize,
    ttl: ttlFlags,
    rdata: []
  };
}

function readTtlAt(packet: Uint8Array, ttlOffset: number): number {
  return (
    ((packet[ttlOffset] << 24) |
      (packet[ttlOffset + 1] << 16) |
      (packet[ttlOffset + 2] << 8) |
      packet[ttlOffset + 3]) >>>
    0
  );
}

/** Find TYPE+CLASS+TTL start offset for the n-th RR after the question. */
function findRrHeaderOffsets(packet: Uint8Array): number[] {
  // Minimal walker for tests: question at 12, then RRs.
  // Names in our synthetics are either uncompressed or single pointers.
  const offsets: number[] = [];
  let pos = 12;
  // skip question name
  while (pos < packet.length) {
    const len = packet[pos];
    if (len === 0) {
      pos += 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      pos += 2;
      break;
    }
    pos += 1 + len;
  }
  pos += 4; // qtype+qclass

  const an = (packet[6] << 8) | packet[7];
  const ns = (packet[8] << 8) | packet[9];
  const ar = (packet[10] << 8) | packet[11];
  const total = an + ns + ar;

  for (let i = 0; i < total; i++) {
    while (pos < packet.length) {
      const len = packet[pos];
      if (len === 0) {
        pos += 1;
        break;
      }
      if ((len & 0xc0) === 0xc0) {
        pos += 2;
        break;
      }
      pos += 1 + len;
    }
    offsets.push(pos); // TYPE starts here
    const rdLength = (packet[pos + 8] << 8) | packet[pos + 9];
    pos += 10 + rdLength;
  }
  return offsets;
}

async function runTests() {
  console.log(">>> [TEST] DNS cache TTL utility (offline synthetic packets)\n");

  // 1. Positive response with mixed TTLs → minimum
  console.log("1. Mixed positive TTLs → min lifetime...");
  {
    const qName = encodeName("a.test");
    // QNAME starts at offset 12
    const pkt = buildPacket({
      qd: { nameBytes: qName },
      answers: [
        {
          nameBytes: pointerTo(12),
          type: 1,
          ttl: 300,
          rdata: aRdata(1, 2, 3, 4)
        },
        {
          nameBytes: pointerTo(12),
          type: 1,
          ttl: 60,
          rdata: aRdata(5, 6, 7, 8)
        }
      ]
    });
    assert.strictEqual(getDnsCacheLifetime(pkt), 60);
    console.log("  Passed.");
  }

  // 2. TTL 0 → uncacheable
  console.log("\n2. TTL 0 → lifetime 0...");
  {
    const pkt = buildPacket({
      qd: { nameBytes: encodeName("b.test") },
      answers: [
        {
          nameBytes: pointerTo(12),
          type: 1,
          ttl: 0,
          rdata: aRdata(9, 9, 9, 9)
        }
      ]
    });
    assert.strictEqual(getDnsCacheLifetime(pkt), 0);
    console.log("  Passed.");
  }

  // 3. Additional non-OPT RR lowers lifetime
  console.log("\n3. Additional RR TTL included in min...");
  {
    const pkt = buildPacket({
      qd: { nameBytes: encodeName("c.test") },
      answers: [
        {
          nameBytes: pointerTo(12),
          type: 1,
          ttl: 120,
          rdata: aRdata(1, 1, 1, 1)
        }
      ],
      additional: [
        {
          nameBytes: encodeName("ns.c.test"),
          type: 1,
          ttl: 30,
          rdata: aRdata(2, 2, 2, 2)
        }
      ]
    });
    assert.strictEqual(getDnsCacheLifetime(pkt), 30);
    console.log("  Passed.");
  }

  // 4. OPT DO flags: ignored for lifetime; preserved by aging
  console.log("\n4. OPT DO flags ignored / preserved...");
  {
    const optFlags = 0x00008000; // DO bit
    const pkt = buildPacket({
      qd: { nameBytes: encodeName("d.test") },
      answers: [
        {
          nameBytes: pointerTo(12),
          type: 1,
          ttl: 90,
          rdata: aRdata(3, 3, 3, 3)
        }
      ],
      additional: [optRr(1232, optFlags)]
    });
    assert.strictEqual(getDnsCacheLifetime(pkt), 90);

    const aged = ageDnsPacketTtls(pkt, 10, 300);
    assert.notStrictEqual(aged, pkt);
    assert.deepStrictEqual(
      Array.from(aged.subarray(0, 12)),
      Array.from(pkt.subarray(0, 12)),
      "header unchanged"
    );

    const hdrs = findRrHeaderOffsets(aged);
    assert.strictEqual(hdrs.length, 2);
    // answer TTL aged: max(0, min(300, 90-10)) = 80
    assert.strictEqual(readTtlAt(aged, hdrs[0] + 4), 80);
    // OPT TTL flags untouched
    assert.strictEqual(readTtlAt(aged, hdrs[1] + 4), optFlags);
    // original untouched
    assert.strictEqual(readTtlAt(pkt, findRrHeaderOffsets(pkt)[1] + 4), optFlags);
    console.log("  Passed.");
  }

  // 5. Negative cache: min(SOA TTL, SOA MINIMUM)
  console.log("\n5. Negative SOA minimum (RFC 2308)...");
  {
    // NXDOMAIN, SOA TTL 600, MINIMUM 100 → 100
    const nx = buildPacket({
      flags: 0x8183, // QR=1, RD, RA, RCODE=3
      qd: { nameBytes: encodeName("missing.neg.test") },
      authority: [
        {
          nameBytes: encodeName("neg.test"),
          type: 6,
          ttl: 600,
          rdata: soaRdata("ns.neg.test", "hostmaster.neg.test", 100)
        }
      ]
    });
    assert.strictEqual(getDnsCacheLifetime(nx), 100);
    const agedNx = ageDnsPacketTtls(nx, 3);
    assert.equal(readTtlAt(agedNx, findRrHeaderOffsets(agedNx)[0] + 4), 97, "Negative SOA TTL must age MINIMUM too");

    // SOA TTL 50, MINIMUM 200 → 50
    const nx2 = buildPacket({
      flags: 0x8183,
      qd: { nameBytes: encodeName("gone.neg.test") },
      authority: [
        {
          nameBytes: encodeName("neg.test"),
          type: 6,
          ttl: 50,
          rdata: soaRdata("ns.neg.test", "hostmaster.neg.test", 200)
        }
      ]
    });
    assert.strictEqual(getDnsCacheLifetime(nx2), 50);

    // NODATA (NOERROR, AN=0) with SOA MINIMUM
    const nodata = buildPacket({
      flags: 0x8180,
      qd: { nameBytes: encodeName("empty.neg.test"), qtype: 28 },
      authority: [
        {
          nameBytes: encodeName("neg.test"),
          type: 6,
          ttl: 400,
          rdata: soaRdata("ns.neg.test", "hostmaster.neg.test", 120)
        }
      ]
    });
    assert.strictEqual(getDnsCacheLifetime(nodata), 120);

    // Other authority RR also minimizes
    const withNs = buildPacket({
      flags: 0x8183,
      qd: { nameBytes: encodeName("x.neg.test") },
      authority: [
        {
          nameBytes: encodeName("neg.test"),
          type: 6,
          ttl: 600,
          rdata: soaRdata("ns.neg.test", "hostmaster.neg.test", 300)
        },
        {
          nameBytes: encodeName("neg.test"),
          type: 2, // NS
          ttl: 40,
          rdata: encodeName("ns.neg.test")
        }
      ]
    });
    assert.strictEqual(getDnsCacheLifetime(withNs), 40);
    console.log("  Passed.");
  }

  // 6. Negative without authority SOA → 0
  console.log("\n6. SOA missing → 0...");
  {
    const pkt = buildPacket({
      flags: 0x8183,
      qd: { nameBytes: encodeName("no-soa.test") }
      // no authority
    });
    assert.strictEqual(getDnsCacheLifetime(pkt), 0);

    // NODATA without SOA
    const nodata = buildPacket({
      qd: { nameBytes: encodeName("nodata-no-soa.test"), qtype: 1 }
    });
    assert.strictEqual(getDnsCacheLifetime(nodata), 0);
    console.log("  Passed.");
  }

  // 7. Truncated packet → 0
  console.log("\n7. Truncated packet → 0...");
  {
    const full = buildPacket({
      qd: { nameBytes: encodeName("trunc.test") },
      answers: [
        {
          nameBytes: pointerTo(12),
          type: 1,
          ttl: 60,
          rdata: aRdata(1, 2, 3, 4)
        }
      ]
    });
    const truncated = full.subarray(0, full.length - 2);
    assert.strictEqual(getDnsCacheLifetime(truncated), 0);
    console.log("  Passed.");
  }

  // 8. Bad compression pointer → 0
  console.log("\n8. Bad compression pointer → 0...");
  {
    const pkt = buildPacket({
      qd: { nameBytes: encodeName("badptr.test") },
      answers: [
        {
          // pointer into the middle of nowhere / non-terminated junk
          nameBytes: [0xc0, 0xfe],
          type: 1,
          ttl: 60,
          rdata: aRdata(1, 2, 3, 4)
        }
      ]
    });
    assert.strictEqual(getDnsCacheLifetime(pkt), 0);
    console.log("  Passed.");
  }

  // 9. TC bit set → 0
  console.log("\n9. TC=1 → 0...");
  {
    const pkt = buildPacket({
      flags: 0x8380, // QR=1, TC=1, RD=1, RA=1
      qd: { nameBytes: encodeName("tc.test") },
      answers: [
        {
          nameBytes: pointerTo(12),
          type: 1,
          ttl: 60,
          rdata: aRdata(1, 2, 3, 4)
        }
      ]
    });
    assert.strictEqual(getDnsCacheLifetime(pkt), 0);
    console.log("  Passed.");
  }

  // 10. RCODE=2 SERVFAIL → 0
  console.log("\n10. RCODE=2 → 0...");
  {
    const pkt = buildPacket({
      flags: 0x8182,
      qd: { nameBytes: encodeName("servfail.test") },
      answers: [
        {
          nameBytes: pointerTo(12),
          type: 1,
          ttl: 60,
          rdata: aRdata(1, 2, 3, 4)
        }
      ]
    });
    assert.strictEqual(getDnsCacheLifetime(pkt), 0);
    console.log("  Passed.");
  }

  // 11. High-bit TTL → treated as 0
  console.log("\n11. High-bit TTL → 0...");
  {
    const pkt = buildPacket({
      qd: { nameBytes: encodeName("hibit.test") },
      answers: [
        {
          nameBytes: pointerTo(12),
          type: 1,
          ttl: 0x80000001,
          rdata: aRdata(1, 2, 3, 4)
        }
      ]
    });
    assert.strictEqual(getDnsCacheLifetime(pkt), 0);
    console.log("  Passed.");
  }

  // 12. ageDnsPacketTtls: ceil elapsed, floor cap, never increase, copy
  console.log("\n12. ageDnsPacketTtls aging / cap / copy...");
  {
    const pkt = buildPacket({
      qd: { nameBytes: encodeName("age.test") },
      answers: [
        {
          nameBytes: pointerTo(12),
          type: 1,
          ttl: 100,
          rdata: aRdata(1, 2, 3, 4)
        },
        {
          nameBytes: pointerTo(12),
          type: 1,
          ttl: 5,
          rdata: aRdata(5, 5, 5, 5)
        }
      ],
      additional: [optRr(1232, 0x00008000)]
    });

    const before = Array.from(pkt);
    // elapsed 1.1 → ceil 2; maxRemaining 50 → floor 50
    const aged = ageDnsPacketTtls(pkt, 1.1, 50.9);
    assert.deepStrictEqual(Array.from(pkt), before, "input not mutated");

    const hdrs = findRrHeaderOffsets(aged);
    assert.strictEqual(readTtlAt(aged, hdrs[0] + 4), 50); // min(50, 100-2)=50
    assert.strictEqual(readTtlAt(aged, hdrs[1] + 4), 3); // min(50, 5-2)=3
    assert.strictEqual(readTtlAt(aged, hdrs[2] + 4), 0x00008000); // OPT intact

    // TTL 0 stays 0; high-bit becomes 0
    const zeroPkt = buildPacket({
      qd: { nameBytes: encodeName("zero.age.test") },
      answers: [
        {
          nameBytes: pointerTo(12),
          type: 1,
          ttl: 0,
          rdata: aRdata(1, 1, 1, 1)
        },
        {
          nameBytes: pointerTo(12),
          type: 1,
          ttl: 0x80000010,
          rdata: aRdata(2, 2, 2, 2)
        }
      ]
    });
    const zeroAged = ageDnsPacketTtls(zeroPkt, 0, 999);
    const zh = findRrHeaderOffsets(zeroAged);
    assert.strictEqual(readTtlAt(zeroAged, zh[0] + 4), 0);
    assert.strictEqual(readTtlAt(zeroAged, zh[1] + 4), 0);
    console.log("  Passed.");
  }

  // 13. Compressed names inside SOA RDATA still parse
  console.log("\n13. SOA RDATA with compressed MNAME/RNAME...");
  {
    // Build manually so MNAME/RNAME can pointer into the owner/qname area.
    const qName = encodeName("soa-compress.zone.test");
    // Layout: header(12) + qname + qtype/qclass + authority SOA
    // We'll put zone owner as uncompressed "zone.test", MNAME pointer to a
    // label we place, RNAME pointer similarly.
    const zoneName = encodeName("zone.test");

    // Assemble with known offsets.
    const header = [
      ...u16(0x2222),
      0x81,
      0x83, // NXDOMAIN
      ...u16(1),
      ...u16(0),
      ...u16(1),
      ...u16(0)
    ];
    const question = [...qName, ...u16(1), ...u16(1)];
    // Authority owner: zone.test (uncompressed)
    const ownerOffset = header.length + question.length;
    const owner = [...zoneName];
    // After owner + TYPE/CLASS/TTL/RDLENGTH, RDATA starts
    // Precompute RDATA with pointers back to ownerOffset for zone.test suffix.

    // Simpler approach: MNAME = pointer to owner (zone.test), RNAME = encode
    // hostmaster + pointer into zone.test labels inside owner.
    // owner = zone.test at ownerOffset
    // "zone" label at ownerOffset, "test" at ownerOffset+5, root at ownerOffset+10
    const mnameBytes = pointerTo(ownerOffset);
    // hostmaster.zone.test via "hostmaster" + pointer to ownerOffset
    const rnameBytes = [10, ...Array.from("hostmaster").map((c) => c.charCodeAt(0)), ...pointerTo(ownerOffset)];
    const fixed = [...u32(1), ...u32(3600), ...u32(600), ...u32(86400), ...u32(75)];
    const rdata = [...mnameBytes, ...rnameBytes, ...fixed];

    const rrHead = [...u16(6), ...u16(1), ...u32(500), ...u16(rdata.length)];
    const pkt = new Uint8Array([
      ...header,
      ...question,
      ...owner,
      ...rrHead,
      ...rdata
    ]);

    assert.strictEqual(getDnsCacheLifetime(pkt), 75); // min(500, 75)
    console.log("  Passed.");
  }

  const mixed = buildPacket({qd: {nameBytes: encodeName("mixed.test")},
    answers: [{nameBytes: pointerTo(12), type: 1, ttl: 30, rdata: [203,0,113,10]}],
    additional: [{nameBytes: encodeName("other.test"), type: 28, ttl: 600, rdata: new Array(16).fill(0)}]});
  const agedMixed = ageDnsPacketTtls(mixed, 3);
  const headers = findRrHeaderOffsets(agedMixed);
  assert.equal(getDnsCacheLifetime(mixed), 30);
  assert.equal(readTtlAt(agedMixed, headers[0] + 4), 27);
  assert.equal(readTtlAt(agedMixed, headers[1] + 4), 597, "Longer RR must not be flattened to cache residency expiry");
  const oversized = new Uint8Array(65536);
  assert.equal(getDnsCacheLifetime(oversized), 0, "Oversized DNS messages must not be cached");
  console.log("\n>>> All DNS cache TTL tests passed (including wire-size limit).");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
