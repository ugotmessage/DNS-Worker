/**
 * Connect-time SSRF / DNS rebinding contract for safeFetch.
 * No production tokens. Private canary is loopback-only.
 *
 * Node: dns.lookup is stubbed via syncBuiltinESMExports so a public-looking
 * hostname resolves to the private canary. Production safeNodeDnsLookup must
 * reject before TCP.
 *
 * Bun: default/named builtin export stubbing differs from Node. This file does
 * not claim that a Node-style dns.lookup monkeypatch worked on Bun. Bun uses
 * explicit safeFetchRuntime.lookup injection. 127.0.0.1.sslip.io is statically
 * rejected by safeFetch, so it is not used as a live connect-time canary here.
 */

import assert from "node:assert/strict";
import dns from "node:dns";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import zlib from "node:zlib";
import { isPublicInternetIP, safeNodeDnsLookup } from "../src/utils/validator";
import { handleMapDataRequest } from "../src/api/mapData";
import {
  closeSafeFetchAgents,
  safeFetch,
  safeFetchRuntime,
  type SafeFetchFn,
  type SafeNodeLookup,
} from "../src/utils/safeFetch";
import { fetchListContent } from "../src/utils/listFetcher";
import { verifyTursoConnection } from "../src/lib/turso/config";
import { createTursoClient } from "../src/lib/turso";

const FIXTURE_HOST = "safe-fetch-fixture.example.com";
const REBIND_HOST = "rebind-proof.example.com";

function isBun(): boolean {
  return Boolean(process.versions.bun);
}

function listen(server: net.Server, host = "127.0.0.1"): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, host, () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("Failed to bind test server"));
        return;
      }
      resolve(addr.port);
    });
  });
}

function closeServer(server: net.Server): Promise<void> {
  return new Promise((resolve) => server.close(() => resolve()));
}

function injectLoopbackLookup(): void {
  const lookup: SafeNodeLookup = (hostname, options, callback) => {
    const cb = typeof options === "function" ? options : callback!;
    const opts = typeof options === "function" ? {} : (options || {});
    const family = 4;
    if (opts.all) {
      cb(null, [{ address: "127.0.0.1", family }]);
    } else {
      cb(null, "127.0.0.1", family);
    }
  };
  safeFetchRuntime.lookup = lookup;
}

async function expectReject(promise: Promise<unknown>, pattern: RegExp, message: string): Promise<void> {
  await assert.rejects(promise, (err: unknown) => {
    const text = err instanceof Error ? err.message : String(err);
    assert.match(text, pattern, `${message}: ${text}`);
    return true;
  });
}

async function testStaticRejection(): Promise<void> {
  const blocked = [
    "file:///etc/passwd",
    "ftp://example.com/list.txt",
    "http://127.0.0.1/secret",
    "http://[::1]/secret",
    "http://169.254.169.254/latest/meta-data",
    "http://localhost/list.txt",
    "http://127.0.0.1.sslip.io/list.txt",
    "http://127.0.0.1.nip.io/list.txt",
    "http://user:password@example.com/list.txt",
    "http://metadata.google.internal/",
  ];
  for (const url of blocked) {
    await expectReject(safeFetch(url), /Blocked|unsupported|credentials|unsafe/i, `static reject ${url}`);
  }

  const listBlocked = await fetchListContent("http://127.0.0.1.sslip.io/malicious.txt", 1024, 1000, () => {});
  assert.equal(listBlocked.count, 0);
  assert.match(listBlocked.error || "", /Invalid list URL/);
  console.log("PASS static URL / protocol / credential / embedded-IP rejection");
}

async function testNodeDnsRebindAndCanary(): Promise<void> {
  if (isBun()) {
    console.log("SKIP Node dns.lookup stub proof on Bun (builtin export stubbing differs; see lookup-injection test)");
    return;
  }

  const original = dns.lookup;
  let connections = 0;
  const canary = net.createServer((socket) => {
    connections += 1;
    socket.destroy();
  });
  const port = await listen(canary);
  let records: Array<{ address: string; family: number }> = [];
  let lookups = 0;

  try {
    (dns as unknown as { lookup: typeof dns.lookup }).lookup = ((
      _host: unknown,
      _opts: unknown,
      cb: (err: NodeJS.ErrnoException | null, addresses: Array<{ address: string; family: number }>) => void
    ) => {
      lookups += 1;
      queueMicrotask(() => cb(null, records));
    }) as unknown as typeof dns.lookup;
    syncBuiltinESMExports();

    const mixedCases: Array<Array<{ address: string; family: number }>> = [
      [{ address: "8.8.8.8", family: 4 }, { address: "127.0.0.1", family: 4 }],
      [{ address: "8.8.8.8", family: 4 }, { address: "10.1.2.3", family: 4 }],
      [{ address: "1.1.1.1", family: 4 }, { address: "::1", family: 6 }],
      [{ address: "8.8.8.8", family: 4 }, { address: "::ffff:127.0.0.1", family: 6 }],
      [{ address: "2606:4700:4700::1111", family: 6 }, { address: "fc00::1", family: 6 }],
    ];

    for (const recs of mixedCases) {
      records = recs;
      await expectReject(
        safeFetch(`http://${REBIND_HOST}:${port}/canary`),
        /Blocked SSRF rebinding target/,
        "mixed/private resolution must be blocked"
      );
    }

    records = [{ address: "127.0.0.1", family: 4 }];
    await expectReject(
      safeFetch(`http://${REBIND_HOST}:${port}/canary`),
      /Blocked SSRF rebinding target/,
      "loopback rebind must be blocked"
    );

    assert.equal(connections, 0, "Private canary must not receive a TCP connection");
    assert.ok(lookups >= mixedCases.length + 1, "Each new connection attempt must perform a fresh DNS lookup");

    const before = lookups;
    records = [{ address: "127.0.0.1", family: 4 }];
    await expectReject(
      safeFetch(`http://${REBIND_HOST}:${port}/canary-again`),
      /Blocked SSRF rebinding target/,
      "reconnect must re-resolve DNS"
    );
    assert.ok(lookups > before, "Reconnect must not reuse a cached positive IP");
    assert.equal(connections, 0);

    console.log(
      JSON.stringify({
        runtime: "node",
        node: process.version,
        guarded_lookups: lookups,
        private_canary_connections: connections,
        pass: true,
      })
    );
  } finally {
    (dns as unknown as { lookup: typeof dns.lookup }).lookup = original;
    syncBuiltinESMExports();
    closeSafeFetchAgents();
    await closeServer(canary);
  }
}

async function testBunLookupInjectionCanary(): Promise<void> {
  let connections = 0;
  let lookups = 0;
  const canary = net.createServer((socket) => {
    connections += 1;
    socket.destroy();
  });
  const port = await listen(canary);
  const originalLookup = safeFetchRuntime.lookup;

  try {
    safeFetchRuntime.lookup = (hostname, options, callback) => {
      lookups += 1;
      const cb = typeof options === "function" ? options : callback!;
      // Inject a private resolution for a public-looking hostname. This is an
      // explicit test hook, not a claim that dns.lookup was monkeypatched.
      const addresses = [{ address: "127.0.0.1", family: 4 }];
      for (const addr of addresses) {
        if (!isPublicInternetIP(addr.address)) {
          cb(new Error(`Blocked SSRF rebinding target ${hostname} -> ${addr.address}`), "", 4);
          return;
        }
      }
      cb(null, addresses);
    };

    await expectReject(
      safeFetch(`http://${REBIND_HOST}:${port}/bun-canary`),
      /Blocked SSRF rebinding target/,
      "injected private lookup must be blocked"
    );
    assert.ok(lookups > 0, "Native HTTP transport must invoke the guarded lookup hook");
    assert.equal(connections, 0, "Private canary must not receive a TCP connection");
    console.log(
      JSON.stringify({
        runtime: isBun() ? "bun" : "node-injection",
        bun: process.versions.bun ?? null,
        lookup_invoked: lookups,
        private_canary_connections: connections,
        module_patch_claimed: false,
        pass: true,
      })
    );
  } finally {
    safeFetchRuntime.lookup = originalLookup;
    closeSafeFetchAgents();
    await closeServer(canary);
  }
}

async function testRedirectsNotFollowedAndKeepAliveDns(): Promise<void> {
  let hitsA = 0;
  let hitsB = 0;
  const server = http.createServer((req, res) => {
    if (req.url === "/from") {
      hitsA += 1;
      res.writeHead(302, { Location: "/to", "Content-Type": "text/plain" });
      res.end("redirect");
      return;
    }
    hitsB += 1;
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("landed");
  });
  const port = await listen(server);
  const originalLookup = safeFetchRuntime.lookup;
  let lookups = 0;

  try {
    injectLoopbackLookup();
    const inner = safeFetchRuntime.lookup;
    safeFetchRuntime.lookup = (hostname, options, callback) => {
      lookups += 1;
      inner(hostname, options, callback);
    };

    const redirected = await safeFetch(`http://${FIXTURE_HOST}:${port}/from`);
    assert.equal(redirected.status, 302);
    assert.equal(redirected.headers.get("location"), "/to");
    assert.equal(await redirected.text(), "redirect");
    assert.equal(hitsA, 1);
    assert.equal(hitsB, 0, "safeFetch must not auto-follow redirects");

    const firstLookups = lookups;
    const ok = await safeFetch(`http://${FIXTURE_HOST}:${port}/to`);
    assert.equal(ok.status, 200);
    assert.equal(await ok.text(), "landed");

    closeSafeFetchAgents();
    const afterClose = lookups;
    const again = await safeFetch(`http://${FIXTURE_HOST}:${port}/to`);
    assert.equal(again.status, 200);
    await again.arrayBuffer();
    assert.ok(lookups > afterClose, "A new connection after agent close must resolve DNS again");
    assert.ok(firstLookups >= 1);

    console.log("PASS manual redirects and fresh DNS after reconnect");
  } finally {
    safeFetchRuntime.lookup = originalLookup;
    closeSafeFetchAgents();
    await closeServer(server);
  }
}

async function testTimeoutCancelAndSize(): Promise<void> {
  const hanging = http.createServer((_req, res) => {
    // Leave the response open until the client aborts.
    void res;
  });
  const hangPort = await listen(hanging);

  const slow = http.createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain" });
    const chunk = Buffer.alloc(16 * 1024, 97);
    let sent = 0;
    const timer = setInterval(() => {
      if (sent >= 32) {
        clearInterval(timer);
        res.end();
        return;
      }
      sent += 1;
      res.write(chunk);
    }, 20);
    res.on("close", () => clearInterval(timer));
  });
  const slowPort = await listen(slow);

  const originalLookup = safeFetchRuntime.lookup;
  try {
    injectLoopbackLookup();

    const timeoutStarted = Date.now();
    await expectReject(
      safeFetch(`http://${FIXTURE_HOST}:${hangPort}/hang`, { signal: AbortSignal.timeout(250) }),
      /abort|timeout|aborted|timed out/i,
      "timeout/abort must reject"
    );
    assert.ok(Date.now() - timeoutStarted < 5_000, "timeout must not wait for the hanging server");

    const controller = new AbortController();
    const pending = safeFetch(`http://${FIXTURE_HOST}:${hangPort}/cancel`, { signal: controller.signal });
    setTimeout(() => controller.abort(), 50);
    await expectReject(pending, /abort|aborted|timed out/i, "AbortSignal must cancel the request");

    const sized = await safeFetch(`http://${FIXTURE_HOST}:${slowPort}/big`, { maxBytes: 20_000 });
    await expectReject(sized.arrayBuffer(), /maxBytes|exceeded/i, "maxBytes must bound the body");

    const streamed = await safeFetch(`http://${FIXTURE_HOST}:${slowPort}/stream`);
    const reader = streamed.body!.getReader();
    const first = await reader.read();
    assert.equal(first.done, false);
    await reader.cancel();

    console.log("PASS timeout, cancel, size bound, and stream cancel");
  } finally {
    safeFetchRuntime.lookup = originalLookup;
    closeSafeFetchAgents();
    await closeServer(hanging);
    await closeServer(slow);
  }
}

async function testDefaultTlsVerification(): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "safe-fetch-tls-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  execFileSync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-days",
    "1",
    "-nodes",
    "-subj",
    `/CN=${FIXTURE_HOST}`,
  ], { stdio: "ignore" });

  const server = https.createServer(
    {
      key: fs.readFileSync(keyPath),
      cert: fs.readFileSync(certPath),
    },
    (_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("insecure-ok");
    }
  );
  const port = await listen(server);
  const originalLookup = safeFetchRuntime.lookup;

  try {
    injectLoopbackLookup();
    await expectReject(
      safeFetch(`https://${FIXTURE_HOST}:${port}/tls`),
      /certificate|unable to verify|self[- ]signed|UNABLE_TO_VERIFY|CERT/i,
      "default TLS verification must reject a self-signed certificate"
    );
    console.log("PASS default TLS certificate verification (self-signed rejected)");
  } finally {
    safeFetchRuntime.lookup = originalLookup;
    closeSafeFetchAgents();
    await closeServer(server);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function testGzipBodyDecoded(): Promise<void> {
  const payload = "||gzip-list.example^\n";
  const gz = zlib.gzipSync(Buffer.from(payload));
  const server = http.createServer((_req, res) => {
    res.writeHead(200, {
      "Content-Type": "text/plain",
      "Content-Encoding": "gzip",
      "Content-Length": String(gz.byteLength),
    });
    res.end(gz);
  });
  const port = await listen(server);
  const originalLookup = safeFetchRuntime.lookup;
  try {
    injectLoopbackLookup();
    const res = await safeFetch(`http://${FIXTURE_HOST}:${port}/gzip-list`);
    assert.equal(res.status, 200);
    assert.equal(await res.text(), payload);
    console.log("PASS gzip Content-Encoding decoded on native transport");
  } finally {
    safeFetchRuntime.lookup = originalLookup;
    closeSafeFetchAgents();
    await closeServer(server);
  }
}

async function testMapDataUsesAdapter(): Promise<void> {
  const originalFetch = safeFetchRuntime.fetch;
  const topology = {
    type: "Topology",
    objects: {
      countries: {
        type: "GeometryCollection",
        geometries: [{ type: "Polygon", id: 4, arcs: [] }],
      },
    },
    arcs: [],
  };
  let hits = 0;
  try {
    safeFetchRuntime.fetch = (async (input) => {
      hits += 1;
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      assert.match(url, /^https:\/\/(cdn\.jsdelivr\.net|openlayers\.org)\//);
      return new Response(JSON.stringify(topology), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as SafeFetchFn;
    const res = await handleMapDataRequest(
      new Request("https://dns-worker.local/world-110m.json"),
      {} as any,
      { waitUntil() {}, passThroughOnException() {} } as any
    );
    assert.equal(res.status, 200);
    const body = await res.json() as { objects?: { countries?: { geometries?: Array<{ id?: string }> } } };
    assert.equal(body.objects?.countries?.geometries?.[0]?.id, "004");
    assert.equal(hits, 1);
    console.log("PASS mapData remote fetch uses safeFetch adapter");
  } finally {
    safeFetchRuntime.fetch = originalFetch;
  }
}

async function testAdapterDoesNotDisableProductionDefault(): Promise<void> {
  const originalFetch: SafeFetchFn = safeFetchRuntime.fetch;
  try {
    safeFetchRuntime.fetch = async () => new Response("fixture", { status: 200 });
    const mocked = await safeFetchRuntime.fetch("http://example.com/");
    assert.equal(await mocked.text(), "fixture");
    await expectReject(safeFetch("http://127.0.0.1/"), /Blocked|unsafe/i, "direct safeFetch stays strict while adapter is mocked");
  } finally {
    safeFetchRuntime.fetch = originalFetch;
  }
  console.log("PASS adapter injection does not disable direct safeFetch checks");
}

async function testTursoUsesAdapterAndRejectsPrivateUrl(): Promise<void> {
  const originalFetch = safeFetchRuntime.fetch;
  let calls = 0;
  try {
    const blocked = await verifyTursoConnection({
      TURSO_DATABASE_URL: "https://127.0.0.1",
      TURSO_AUTH_TOKEN: "token",
    });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.errorCode, "invalid_url");

    safeFetchRuntime.fetch = (async (input) => {
      calls += 1;
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      assert.match(url, /\/v2\/pipeline$/);
      return new Response(JSON.stringify({ results: [{ type: "ok", response: { type: "execute", result: {} } }] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as SafeFetchFn;

    const health = await verifyTursoConnection({
      TURSO_DATABASE_URL: "https://mock-turso.example.com",
      TURSO_AUTH_TOKEN: "token-abc",
    });
    assert.equal(health.ok, true);
    assert.ok(calls >= 1);

    const client = createTursoClient("https://mock-turso.example.com", "token-abc");
    calls = 0;
    await client.executePipeline([{ type: "execute", stmt: { sql: "SELECT 1" } }, { type: "close" }]);
    assert.equal(calls, 1, "Turso client pipeline must use the safeFetch adapter");
    console.log("PASS Turso health/client adapter routing and private URL rejection");
  } finally {
    safeFetchRuntime.fetch = originalFetch;
  }
}

async function main(): Promise<void> {
  const originalLookup = safeFetchRuntime.lookup;
  const originalFetch = safeFetchRuntime.fetch;
  try {
    await testStaticRejection();
    await testNodeDnsRebindAndCanary();
    await testBunLookupInjectionCanary();
    await testRedirectsNotFollowedAndKeepAliveDns();
    await testTimeoutCancelAndSize();
    await testDefaultTlsVerification();
    await testGzipBodyDecoded();
    await testMapDataUsesAdapter();
    await testAdapterDoesNotDisableProductionDefault();
    await testTursoUsesAdapterAndRejectsPrivateUrl();
    console.log("ALL safeFetch SSRF/rebinding contract tests passed");
  } finally {
    safeFetchRuntime.lookup = originalLookup === safeNodeDnsLookup ? safeNodeDnsLookup : originalLookup;
    safeFetchRuntime.fetch = originalFetch;
    closeSafeFetchAgents();
  }
}

main().then(() => process.exit(0)).catch((err) => {
  console.error(err);
  process.exit(1);
});
