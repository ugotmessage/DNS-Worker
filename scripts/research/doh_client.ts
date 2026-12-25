/**
 * HTTP/2 DoH client helpers (worker inbound + direct upstream comparison).
 */

import fs from 'node:fs';
import http2 from 'node:http2';
import { buildDNSQuery, parseDNSAnswer } from '../../src/utils/dns';
import {
  dnsHeaderId,
  dnsQrOk,
  dnsRcode,
  ResourceTracker,
  TransportMode,
} from './shared';

export interface DohQueryResult {
  ok: boolean;
  status: number;
  latency_ms: number;
  dns_id_query: number;
  dns_id_response: number | null;
  rcode: number | null;
  answers: ReturnType<typeof parseDNSAnswer>;
  error?: string;
  nxdomain_valid: boolean;
  rcode_failure: boolean;
}

export interface SessionStats {
  sessions_opened: number;
  sessions_reused: number;
}

export interface WorkerTarget {
  host: string;
  port: number;
  /** Access token path segment — never log. */
  token: string;
  ca?: Buffer;
  servername: string;
}

function assertDnsResponse(query: Uint8Array, answer: Uint8Array, expectType: string): {
  rcode: number;
  nxdomain_valid: boolean;
  rcode_failure: boolean;
  answers: ReturnType<typeof parseDNSAnswer>;
} {
  if (!dnsQrOk(answer)) {
    throw new Error('DNS response QR bit not set');
  }
  const qid = dnsHeaderId(query);
  const rid = dnsHeaderId(answer);
  if (qid !== rid) {
    throw new Error(`DNS ID mismatch query=${qid} response=${rid}`);
  }
  const rcode = dnsRcode(answer);
  const answers = parseDNSAnswer(answer);
  for (const a of answers) {
    if (a.type !== expectType && a.type !== 'CNAME') {
      throw new Error(`Unexpected answer type ${a.type}, expected ${expectType}`);
    }
  }
  const nxdomain_valid = rcode === 3;
  // Treat SERVFAIL/REFUSED/FORMERR as failures; NOERROR + NXDOMAIN are valid outcomes.
  const rcode_failure = rcode !== 0 && rcode !== 3;
  return { rcode, nxdomain_valid, rcode_failure, answers };
}

export class Http2DohSession {
  private session: http2.ClientHttp2Session | null = null;
  private readonly connectAuthority: string;
  private readonly requestAuthority: string;
  private readonly connectOpts: http2.ClientSessionOptions & {
    servername?: string;
    ca?: Buffer;
    rejectUnauthorized?: boolean;
  };
  readonly stats: SessionStats = { sessions_opened: 0, sessions_reused: 0 };
  readonly resources = new ResourceTracker();

  constructor(
    /** TCP connect host (127.0.0.1 for local harness). */
    connectHost: string,
    port: number,
    opts: {
      ca?: Buffer;
      /** TLS SNI + HTTP/2 :authority host (e.g. doh.dns.local). */
      authorityHost: string;
      rejectUnauthorized?: boolean;
    }
  ) {
    this.connectAuthority = `https://${connectHost}:${port}`;
    this.requestAuthority = `${opts.authorityHost}:${port}`;
    this.connectOpts = {
      ca: opts.ca,
      servername: opts.authorityHost,
      rejectUnauthorized: opts.rejectUnauthorized ?? true,
    };
  }

  private ensureSession(forceNew: boolean): http2.ClientHttp2Session {
    if (forceNew && this.session) {
      try {
        this.session.close();
      } catch {
        /* ignore */
      }
      this.session = null;
    }
    if (this.session && !this.session.closed && !this.session.destroyed) {
      this.stats.sessions_reused += 1;
      return this.session;
    }
    this.session = http2.connect(this.connectAuthority, this.connectOpts);
    this.stats.sessions_opened += 1;
    this.session.on('error', () => {
      /* surfaced per-request */
    });
    return this.session;
  }

  async request(
    pathWithToken: string,
    domain: string,
    type: string,
    transport: TransportMode
  ): Promise<DohQueryResult> {
    this.resources.sample();
    const query = buildDNSQuery(domain, type);
    const qid = dnsHeaderId(query);
    const started = performance.now();
    const session = this.ensureSession(transport === 'cold_connection');

    try {
      const body = Buffer.from(query);
      const payload = await new Promise<{ status: number; body: Buffer }>((resolve, reject) => {
        const req = session.request({
          ':method': 'POST',
          ':path': pathWithToken,
          ':authority': this.requestAuthority,
          'content-type': 'application/dns-message',
          accept: 'application/dns-message',
          'content-length': body.length,
        });
        const timer = setTimeout(() => { req.destroy(new Error('DoH request timeout')); reject(new Error('DoH request timeout')); }, 15000);
        req.once('close', () => clearTimeout(timer));
        const chunks: Buffer[] = [];
        let status = 0;
        req.on('response', (headers) => {
          status = Number(headers[':status'] || 0);
        });
        req.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
        req.on('end', () => resolve({ status, body: Buffer.concat(chunks) }));
        req.on('error', reject);
        req.end(body);
      });

      const latency_ms = performance.now() - started;
      if (payload.status !== 200) {
        return {
          ok: false,
          status: payload.status,
          latency_ms,
          dns_id_query: qid,
          dns_id_response: null,
          rcode: null,
          answers: [],
          error: `HTTP ${payload.status}`,
          nxdomain_valid: false,
          rcode_failure: true,
        };
      }

      const answer = new Uint8Array(payload.body);
      const checked = assertDnsResponse(query, answer, type);
      return {
        ok: !checked.rcode_failure,
        status: 200,
        latency_ms,
        dns_id_query: qid,
        dns_id_response: dnsHeaderId(answer),
        rcode: checked.rcode,
        answers: checked.answers,
        nxdomain_valid: checked.nxdomain_valid,
        rcode_failure: checked.rcode_failure,
      };
    } catch (err: any) {
      return {
        ok: false,
        status: 0,
        latency_ms: performance.now() - started,
        dns_id_query: qid,
        dns_id_response: null,
        rcode: null,
        answers: [],
        error: String(err?.message || err),
        nxdomain_valid: false,
        rcode_failure: true,
      };
    }
  }

  async queryWorker(
    target: WorkerTarget,
    domain: string,
    type: string,
    transport: TransportMode
  ): Promise<DohQueryResult> {
    return this.request(`/${target.token}`, domain, type, transport);
  }

  close(): void {
    if (this.session) {
      try {
        this.session.close();
      } catch {
        /* ignore */
      }
      this.session = null;
    }
  }
}

export function createWorkerClient(target: WorkerTarget): Http2DohSession {
  return new Http2DohSession('127.0.0.1', target.port, {
    ca: target.ca,
    authorityHost: target.servername || target.host,
    rejectUnauthorized: true,
  });
}

/**
 * Direct upstream DoH over HTTP/2 with verified TLS (real NextDNS / public resolver).
 * Upstream URL must come from env; only hostname is retained by callers.
 */
export class DirectUpstreamClient {
  private session: http2.ClientHttp2Session | null = null;
  private readonly origin: string;
  private readonly path: string;
  readonly stats: SessionStats = { sessions_opened: 0, sessions_reused: 0 };
  readonly resources = new ResourceTracker();
  readonly hostname: string;

  constructor(upstreamUrl: string) {
    const u = new URL(upstreamUrl);
    if (u.protocol !== 'https:') {
      throw new Error('Direct upstream comparison requires https:// URL');
    }
    this.hostname = u.hostname;
    this.origin = u.origin;
    this.path = `${u.pathname}${u.search}` || '/dns-query';
  }

  private ensureSession(forceNew: boolean): http2.ClientHttp2Session {
    if (forceNew && this.session) {
      try {
        this.session.close();
      } catch {
        /* ignore */
      }
      this.session = null;
    }
    if (this.session && !this.session.closed && !this.session.destroyed) {
      this.stats.sessions_reused += 1;
      return this.session;
    }
    this.session = http2.connect(this.origin, {
      servername: this.hostname,
      rejectUnauthorized: true,
    });
    this.stats.sessions_opened += 1;
    this.session.on('error', () => {});
    return this.session;
  }

  async query(domain: string, type: string, transport: TransportMode): Promise<DohQueryResult> {
    if (transport === 'cold_connection') {
      // One independent owner per query: closing the shared session during another
      // stream's TLS handshake invalidates a concurrent cold-connection experiment.
      const single = new DirectUpstreamClient(this.origin + this.path);
      this.stats.sessions_opened++;
      try { return await single.query(domain, type, 'reused_connection'); }
      finally { single.close(); }
    }
    this.resources.sample();
    const query = buildDNSQuery(domain, type);
    const qid = dnsHeaderId(query);
    const started = performance.now();
    const session = this.ensureSession(false);
    try {
      const body = Buffer.from(query);
      const payload = await new Promise<{ status: number; body: Buffer }>((resolve, reject) => {
        const req = session.request({
          ':method': 'POST',
          ':path': this.path,
          'content-type': 'application/dns-message',
          accept: 'application/dns-message',
          'content-length': body.length,
        });
        const timer = setTimeout(() => { req.destroy(new Error('DoH request timeout')); reject(new Error('DoH request timeout')); }, 15000);
        req.once('close', () => clearTimeout(timer));
        const chunks: Buffer[] = [];
        let status = 0;
        req.on('response', (headers) => {
          status = Number(headers[':status'] || 0);
        });
        req.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
        req.on('end', () => resolve({ status, body: Buffer.concat(chunks) }));
        req.on('error', reject);
        req.end(body);
      });
      const latency_ms = performance.now() - started;
      if (payload.status !== 200) {
        return {
          ok: false,
          status: payload.status,
          latency_ms,
          dns_id_query: qid,
          dns_id_response: null,
          rcode: null,
          answers: [],
          error: `HTTP ${payload.status}`,
          nxdomain_valid: false,
          rcode_failure: true,
        };
      }
      const answer = new Uint8Array(payload.body);
      const checked = assertDnsResponse(query, answer, type);
      return {
        ok: !checked.rcode_failure,
        status: 200,
        latency_ms,
        dns_id_query: qid,
        dns_id_response: dnsHeaderId(answer),
        rcode: checked.rcode,
        answers: checked.answers,
        nxdomain_valid: checked.nxdomain_valid,
        rcode_failure: checked.rcode_failure,
      };
    } catch (err: any) {
      return {
        ok: false,
        status: 0,
        latency_ms: performance.now() - started,
        dns_id_query: qid,
        dns_id_response: null,
        rcode: null,
        answers: [],
        error: String(err?.message || err),
        nxdomain_valid: false,
        rcode_failure: true,
      };
    }
  }

  close(): void {
    if (this.session) {
      try {
        this.session.close();
      } catch {
        /* ignore */
      }
      this.session = null;
    }
  }
}

export function loadCa(certPath: string): Buffer {
  return fs.readFileSync(certPath);
}

export async function mapPool<T, R>(
  items: T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (true) {
      const i = next++;
      if (i >= items.length) return;
      results[i] = await worker(items[i], i);
    }
  });
  await Promise.all(runners);
  return results;
}
