/**
 * @file safeFetch.ts
 * @description SSRF-safe HTTP(S) fetch for Node.js / Bun Serverfull and Cloudflare Workers Edge.
 *
 * Security model:
 * - Every request applies static URL rejection (`isSafeUrl`) before any transport I/O.
 * - Node/Bun: native `http`/`https.request` with connect-time `safeNodeDnsLookup` that
 *   verifies ALL resolved addresses immediately before TCP connect. This closes the
 *   TOCTOU gap of `isSafeUrlWithDnsCheck()` + independent `fetch()` re-resolution.
 * - TLS uses the original hostname for SNI / certificate verification. Default
 *   `rejectUnauthorized` remains enabled. No custom CA, no positive IP cache.
 * - Redirects are never auto-followed (`redirect: "manual"` semantics).
 * - Cloudflare Workers Edge cannot pin connect-time DNS; Edge keeps static validation
 *   plus platform `fetch()` and documents that limitation.
 *
 * Native `node:http` / `node:https` / `node:tls` / `node:zlib` are imported lazily so
 * Cloudflare Worker bundles never evaluate those builtins.
 *
 * Tests inject fixtures through the mutable `safeFetchRuntime` adapter object.
 * Production always defaults to the secure implementations; there is no env switch
 * that disables SSRF checks and no automatic mock detection.
 */

import { isSafeUrl, safeNodeDnsLookup } from "./validator";
import { isForcePqcEnabled, isNodeRuntime, getPqcTlsOptionsSync } from "./tlsConfig";

export type SafeNodeLookup = typeof safeNodeDnsLookup;

export type SafeFetchFn = (
  input: string | URL | Request,
  init?: SafeFetchInit
) => Promise<Response>;

export interface SafeFetchInit extends RequestInit {
  /** Optional decoded-body byte cap. Exceeding it cancels the stream. */
  maxBytes?: number;
  /** When true (or when FORCE_PQC is enabled), plaintext `http://` is rejected. */
  forcePqc?: boolean;
}

export interface SafeFetchRuntime {
  fetch: SafeFetchFn;
  lookup: SafeNodeLookup;
}

const DEFAULT_KEEPALIVE_MAX_SOCKETS = 16;
const DEFAULT_KEEPALIVE_MAX_FREE_SOCKETS = 4;
const DEFAULT_KEEPALIVE_MS = 1_000;
const DEFAULT_AGENT_TIMEOUT_MS = 30_000;

type HttpModule = typeof import("node:http");
type HttpsModule = typeof import("node:https");
type TlsModule = typeof import("node:tls");
type ZlibModule = typeof import("node:zlib");
type HttpAgent = InstanceType<HttpModule["Agent"]>;
type HttpsAgent = InstanceType<HttpsModule["Agent"]>;

let httpModulePromise: Promise<HttpModule> | null = null;
let httpsModulePromise: Promise<HttpsModule> | null = null;
let tlsModulePromise: Promise<TlsModule> | null = null;
let zlibModulePromise: Promise<ZlibModule> | null = null;

let httpAgent: HttpAgent | null = null;
let httpsPreferredAgent: HttpsAgent | null = null;
let httpsStrictAgent: HttpsAgent | null = null;

function loadHttp(): Promise<HttpModule> {
  if (!httpModulePromise) httpModulePromise = import("node:http");
  return httpModulePromise;
}

function loadHttps(): Promise<HttpsModule> {
  if (!httpsModulePromise) httpsModulePromise = import("node:https");
  return httpsModulePromise;
}

function loadTls(): Promise<TlsModule> {
  if (!tlsModulePromise) tlsModulePromise = import("node:tls");
  return tlsModulePromise;
}

function loadZlib(): Promise<ZlibModule> {
  if (!zlibModulePromise) zlibModulePromise = import("node:zlib");
  return zlibModulePromise;
}

/**
 * Mutable adapter used by listFetcher / Turso / mapData.
 * Tests replace `fetch` and/or `lookup`; production code must not auto-detect mocks.
 */
export const safeFetchRuntime: SafeFetchRuntime = {
  fetch: safeFetch,
  lookup: safeNodeDnsLookup,
};

export function closeSafeFetchAgents(): void {
  httpAgent?.destroy();
  httpsPreferredAgent?.destroy();
  httpsStrictAgent?.destroy();
  httpAgent = null;
  httpsPreferredAgent = null;
  httpsStrictAgent = null;
}

function abortError(signal?: AbortSignal | null, fallback = "The operation was aborted"): Error {
  const reason = signal?.reason;
  if (reason instanceof Error) return reason;
  const err = new Error(typeof reason === "string" && reason ? reason : fallback);
  err.name = "AbortError";
  return err;
}

function toUrl(input: string | URL | Request): URL {
  if (typeof input === "string") return new URL(input);
  if (input instanceof URL) return input;
  return new URL(input.url);
}

function headerRecord(initHeaders: HeadersInit | undefined, requestHeaders?: Headers): Record<string, string> {
  const headers = new Headers(requestHeaders);
  if (initHeaders) {
    const extra = new Headers(initHeaders);
    extra.forEach((value, key) => {
      headers.set(key, value);
    });
  }
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key] = value;
  });
  return out;
}

function mergeInit(input: string | URL | Request, init?: SafeFetchInit): SafeFetchInit {
  if (!(typeof Request !== "undefined" && input instanceof Request)) {
    return init ?? {};
  }
  return {
    method: init?.method ?? input.method,
    headers: init?.headers ?? input.headers,
    body: init?.body ?? (input.bodyUsed ? undefined : input.body),
    signal: init?.signal ?? input.signal,
    maxBytes: init?.maxBytes,
    forcePqc: init?.forcePqc,
  };
}

function bodyToBuffer(body: BodyInit | null | undefined): Buffer | null {
  if (body == null) return null;
  if (typeof body === "string") return Buffer.from(body);
  if (body instanceof Uint8Array) return Buffer.from(body);
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  if (ArrayBuffer.isView(body)) {
    return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  }
  throw new Error("safeFetch currently supports string or binary request bodies only");
}

function isIpHostname(hostname: string): boolean {
  return hostname.includes(":") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname);
}

function guardedLookup(
  hostname: string,
  options: unknown,
  callback?: (err: NodeJS.ErrnoException | null, address: string | Array<{ address: string; family: number }>, family?: number) => void
): void {
  safeFetchRuntime.lookup(hostname, options, callback);
}

function agentCommonOptions(): Record<string, unknown> {
  return {
    keepAlive: true,
    keepAliveMsecs: DEFAULT_KEEPALIVE_MS,
    maxSockets: DEFAULT_KEEPALIVE_MAX_SOCKETS,
    maxFreeSockets: DEFAULT_KEEPALIVE_MAX_FREE_SOCKETS,
    timeout: DEFAULT_AGENT_TIMEOUT_MS,
    scheduling: "fifo",
    lookup: guardedLookup,
  };
}

async function getHttpAgent(): Promise<HttpAgent> {
  if (httpAgent) return httpAgent;
  const http = await loadHttp();
  httpAgent = new http.Agent(agentCommonOptions() as ConstructorParameters<HttpModule["Agent"]>[0]);
  return httpAgent;
}

async function getHttpsAgent(strictPqc: boolean): Promise<HttpsAgent> {
  if (strictPqc && httpsStrictAgent) return httpsStrictAgent;
  if (!strictPqc && httpsPreferredAgent) return httpsPreferredAgent;

  const https = await loadHttps();
  const tls = await loadTls();
  const pqc = getPqcTlsOptionsSync(tls, strictPqc);
  const agent = new https.Agent({
    ...agentCommonOptions(),
    rejectUnauthorized: true,
    ecdhCurve: pqc.ecdhCurve,
    ...(pqc.minVersion ? { minVersion: pqc.minVersion } : {}),
  } as ConstructorParameters<HttpsModule["Agent"]>[0]);

  if (strictPqc) httpsStrictAgent = agent;
  else httpsPreferredAgent = agent;
  return agent;
}

function nodeStreamToWeb(
  readable: NodeJS.ReadableStream & { pause?: () => void; resume?: () => void; destroy?: (err?: Error) => void },
  signal: AbortSignal | undefined,
  maxBytes: number | undefined,
  onCancel: () => void
): ReadableStream<Uint8Array> {
  let total = 0;
  let settled = false;

  return new ReadableStream<Uint8Array>({
    start(controller) {
      const fail = (err: Error) => {
        if (settled) return;
        settled = true;
        try {
          controller.error(err);
        } catch {
          // Controller may already be closed.
        }
      };

      const onAbort = () => {
        onCancel();
        fail(abortError(signal));
      };

      if (signal) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
      }

      readable.on("data", (chunk: Buffer | string) => {
        if (settled) return;
        const bytes = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
        total += bytes.byteLength;
        if (maxBytes !== undefined && total > maxBytes) {
          onCancel();
          fail(new Error(`Response body exceeded maxBytes (${maxBytes})`));
          return;
        }
        controller.enqueue(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
        const desired = controller.desiredSize;
        if (desired !== null && desired <= 0 && typeof readable.pause === "function") {
          readable.pause();
        }
      });

      readable.on("end", () => {
        if (settled) return;
        settled = true;
        if (signal) signal.removeEventListener("abort", onAbort);
        controller.close();
      });

      readable.on("error", (err: Error) => {
        if (signal) signal.removeEventListener("abort", onAbort);
        fail(err);
      });
    },
    pull() {
      if (typeof readable.resume === "function") readable.resume();
    },
    cancel() {
      settled = true;
      onCancel();
    },
  });
}

async function decodeBodyStream(
  incoming: import("node:http").IncomingMessage,
  signal: AbortSignal | undefined,
  maxBytes: number | undefined,
  destroy: () => void
): Promise<{ stream: ReadableStream<Uint8Array> | null; headers: Headers }> {
  const headers = new Headers();
  const raw = incoming.headers;
  for (const [key, value] of Object.entries(raw)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const item of value) headers.append(key, item);
    } else {
      headers.set(key, value);
    }
  }

  const status = incoming.statusCode ?? 0;
  if (status === 204 || status === 205 || status === 304) {
    incoming.resume();
    return { stream: null, headers };
  }

  const encoding = (headers.get("content-encoding") || "").trim().toLowerCase();
  let source: NodeJS.ReadableStream = incoming;

  if (encoding && encoding !== "identity") {
    const zlib = await loadZlib();
    if (encoding === "gzip" || encoding === "x-gzip") {
      source = incoming.pipe(zlib.createGunzip());
    } else if (encoding === "deflate") {
      source = incoming.pipe(zlib.createInflate());
    } else if (encoding === "br") {
      source = incoming.pipe(zlib.createBrotliDecompress());
    }
    if (source !== incoming) {
      headers.delete("content-encoding");
      headers.delete("content-length");
    }
  }

  return {
    stream: nodeStreamToWeb(
      source as NodeJS.ReadableStream & { pause?: () => void; resume?: () => void; destroy?: (err?: Error) => void },
      signal,
      maxBytes,
      destroy
    ),
    headers,
  };
}

function assertSafeHttpUrl(url: URL, forcePqc: boolean): void {
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error(`Blocked unsupported URL protocol: ${url.protocol}`);
  }
  if (url.username || url.password) {
    throw new Error("Blocked URL with embedded credentials");
  }
  if (!isSafeUrl(url.toString())) {
    throw new Error("Blocked unsafe URL. Private networks, localhosts, credentials, and internal domains are not allowed.");
  }
  if (forcePqc && url.protocol !== "https:") {
    throw new Error("FORCE_PQC=true forbids plaintext http:// requests");
  }
}

async function nativeSafeFetch(url: URL, init: SafeFetchInit | undefined, forcePqc: boolean): Promise<Response> {
  const signal = init?.signal ?? undefined;
  if (signal?.aborted) {
    throw abortError(signal);
  }

  const isHttps = url.protocol === "https:";
  const lib = isHttps ? await loadHttps() : await loadHttp();
  const agent = isHttps ? await getHttpsAgent(forcePqc) : await getHttpAgent();
  const method = (init?.method || (init?.body != null ? "POST" : "GET")).toUpperCase();
  const headers = headerRecord(init?.headers);
  if (!headers.host && !headers.Host) {
    headers.Host = url.host;
  }

  const payload = bodyToBuffer(init?.body ?? null);
  if (payload && !headers["content-length"] && !headers["Content-Length"]) {
    headers["Content-Length"] = String(payload.byteLength);
  }

  const hostname = url.hostname.replace(/^\[|\]$/g, "");
  const port = url.port ? Number(url.port) : isHttps ? 443 : 80;
  const path = `${url.pathname}${url.search}`;
  const maxBytes = init?.maxBytes;

  return new Promise<Response>((resolve, reject) => {
    let settled = false;

    const fail = (err: unknown) => {
      if (settled) return;
      settled = true;
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const req = (lib as HttpsModule).request({
      protocol: url.protocol,
      hostname,
      port,
      path,
      method,
      headers,
      agent,
      lookup: guardedLookup,
      ...(isHttps
        ? {
            servername: isIpHostname(hostname) ? undefined : hostname,
            rejectUnauthorized: true,
          }
        : {}),
    });

    const destroyReq = () => {
      try {
        req.destroy();
      } catch {
        // Ignore destroy races.
      }
    };

    const onAbort = () => {
      destroyReq();
      fail(abortError(signal));
    };

    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }

    req.on("error", (err) => {
      if (signal) signal.removeEventListener("abort", onAbort);
      fail(err);
    });

    req.on("timeout", () => {
      destroyReq();
      const err = new Error("Request timed out");
      err.name = "TimeoutError";
      fail(err);
    });

    req.on("response", (incoming) => {
      void (async () => {
        try {
          const destroy = () => {
            destroyReq();
            incoming.destroy();
          };
          const { stream, headers: responseHeaders } = await decodeBodyStream(
            incoming,
            signal,
            maxBytes,
            destroy
          );
          if (settled) {
            destroy();
            return;
          }
          settled = true;
          if (signal) {
            // Keep abort wired through the body stream; request-level listener can stay.
          }
          resolve(
            new Response(stream, {
              status: incoming.statusCode ?? 0,
              statusText: incoming.statusMessage || "",
              headers: responseHeaders,
            })
          );
        } catch (err) {
          fail(err);
        }
      })();
    });

    if (payload) req.write(payload);
    req.end();
  });
}

async function edgeSafeFetch(url: URL, init: SafeFetchInit | undefined, forcePqc: boolean): Promise<Response> {
  assertSafeHttpUrl(url, forcePqc);
  const { maxBytes, forcePqc: _forcePqc, redirect: _redirect, ...rest } = init ?? {};
  const response = await fetch(url, {
    ...rest,
    redirect: "manual",
  });

  if (maxBytes === undefined || !response.body) {
    return response;
  }

  const reader = response.body.getReader();
  let total = 0;
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      const { done, value } = await reader.read();
      if (done) {
        controller.close();
        return;
      }
      if (!value) return;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        controller.error(new Error(`Response body exceeded maxBytes (${maxBytes})`));
        return;
      }
      controller.enqueue(value);
    },
    async cancel() {
      await reader.cancel().catch(() => {});
    },
  });

  return new Response(stream, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

/**
 * SSRF-safe fetch.
 *
 * Node/Bun: static URL rejection + native HTTP(S) with connect-time DNS pinning.
 * Edge: static URL rejection + platform fetch with manual redirects. Edge cannot
 * observe or pin the addresses chosen by the isolate's `fetch()` implementation.
 */
export async function safeFetch(
  input: string | URL | Request,
  init?: SafeFetchInit
): Promise<Response> {
  const url = toUrl(input);
  const merged = mergeInit(input, init);
  const forcePqc = merged.forcePqc ?? isForcePqcEnabled();
  assertSafeHttpUrl(url, forcePqc);

  if (!isNodeRuntime()) {
    return edgeSafeFetch(url, merged, forcePqc);
  }

  return nativeSafeFetch(url, merged, forcePqc);
}
