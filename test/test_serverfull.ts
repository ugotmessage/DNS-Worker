/**
 * @file test_serverfull.ts
 * @description Comprehensive test for Serverfull mode:
 * - SQLite initialization and migrations
 * - Classic UDP DNS resolution (port 15353)
 * - DoT resolution with TLS self-signed certificate and SNI routing (port 18853)
 * - Hybrid HTTPS origins, Cloudflare Access JWT, and DoH/API handling
 */

import fs from 'node:fs';
import path from 'node:path';
import dgram from 'node:dgram';
import tls from 'node:tls';
import https from 'node:https';
import http from 'node:http';
import http2 from 'node:http2';
import assert from 'node:assert';
import { execSync } from 'node:child_process';
import { initNodeGlobals } from '../src/serverfull/cache';
import { initServerfullDb } from '../src/serverfull/db';
import { UdpDnsServer } from '../src/serverfull/udp';
import { DotDnsServer } from '../src/serverfull/dot';
import { HttpServer, HttpsServer } from '../src/serverfull/http';
import { buildDNSQuery, parseDNSAnswer } from '../src/utils/dns';
import { ListBloomModel } from '../src/models/listBloom';
import { ProfileBloomModel } from '../src/models/profileBloom';
import { BloomFilter } from '../src/utils/bloom';
import { Env } from '../src/types';
import { getAccessFixture, type AccessFixture } from './helpers/accessFixture';

const PUBLIC_DOH_ORIGIN = 'https://dns.example.com';
const ADMIN_WEB_ORIGIN = 'https://admin.example.com';
const ADMIN_HOST = 'admin.example.com';
const PUBLIC_DOH_HOST = 'dns.example.com';
const TLS_FIXTURE_SNI = 'dns.local';
const LEGACY_PROFILE_KEY = 'testkey123';
const STRONG_AP_TOKEN = 'A1b2C3d4E5f6G7h8I9j0KlMnOp';
const DOH_DNS_QUERY = 'AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB';
const REQUEST_TIMEOUT_MS = 12_000;
const UDP_TIMEOUT_MS = 5_000;
const DOH_TIMEOUT_MS = 20_000;

type NodeHttpHeaders = http.IncomingHttpHeaders;

interface LoopbackHttpResult {
  status: number;
  headers: NodeHttpHeaders;
  body: Buffer;
  setCookie: string[];
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`${label} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

function collectSetCookie(headers: NodeHttpHeaders): string[] {
  const raw = headers['set-cookie'];
  if (!raw) return [];
  return Array.isArray(raw) ? raw : [raw];
}

function cookieHasSecureFlag(cookie: string): boolean {
  return /(?:^|;\s*)Secure(?:;|$)/i.test(cookie);
}

function tlsFixtureOptions(ca: Buffer): Pick<tls.ConnectionOptions, 'ca' | 'servername' | 'rejectUnauthorized' | 'checkServerIdentity'> {
  return {
    ca,
    servername: TLS_FIXTURE_SNI,
    rejectUnauthorized: true,
    checkServerIdentity: (_host, cert) => tls.checkServerIdentity(TLS_FIXTURE_SNI, cert)
  };
}

function loopbackRequest(options: {
  protocol: 'http' | 'https';
  port: number;
  path: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
  timeoutMs?: number;
  tlsCa?: Buffer;
}): Promise<LoopbackHttpResult> {
  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;
  const requestPromise = new Promise<LoopbackHttpResult>((resolve, reject) => {
    const headers = { Connection: 'close', ...(options.headers || {}) };
    const reqOptions: http.RequestOptions | https.RequestOptions = {
      host: '127.0.0.1',
      port: options.port,
      path: options.path,
      method: options.method || 'GET',
      headers,
      ...(options.protocol === 'https' ? tlsFixtureOptions(options.tlsCa as Buffer) : {})
    };
    const transport = options.protocol === 'https' ? https : http;
    const req = transport.request(reqOptions, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
      res.on('end', () => {
        resolve({
          status: res.statusCode || 0,
          headers: res.headers,
          body: Buffer.concat(chunks),
          setCookie: collectSetCookie(res.headers)
        });
      });
    });
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`${options.method || 'GET'} ${options.path} timed out after ${timeoutMs}ms`));
    });
    req.on('error', reject);
    if (options.body) req.write(options.body);
    req.end();
  });
  return withTimeout(requestPromise, timeoutMs + 500, `${options.protocol} ${options.path}`);
}

function adminProxyHeaders(
  accessJwt: string | null,
  extra: Record<string, string> = {}
): Record<string, string> {
  const headers: Record<string, string> = {
    Host: ADMIN_HOST,
    'X-Forwarded-Proto': 'https',
    ...extra
  };
  if (accessJwt) headers['Cf-Access-Jwt-Assertion'] = accessJwt;
  return headers;
}

function publicDohHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    Host: PUBLIC_DOH_HOST,
    'X-Forwarded-Proto': 'https',
    Accept: 'application/dns-message',
    ...extra
  };
}

async function udpQuery(port: number, packet: Uint8Array, label: string): Promise<Buffer> {
  return withTimeout(new Promise<Buffer>((resolve, reject) => {
    const clientSocket = dgram.createSocket('udp4');
    const finish = (err?: Error, msg?: Buffer) => {
      try { clientSocket.close(); } catch {}
      if (err) reject(err);
      else resolve(msg as Buffer);
    };
    clientSocket.once('message', (msg) => finish(undefined, msg));
    clientSocket.once('error', (err) => finish(err));
    clientSocket.send(packet, port, '127.0.0.1', (err) => {
      if (err) finish(err);
    });
  }), UDP_TIMEOUT_MS, label);
}

async function stopIfStarted(server: { stop(): Promise<void> } | null): Promise<void> {
  if (!server) return;
  try {
    await withTimeout(server.stop(), 4_000, 'server stop');
  } catch (err) {
    console.warn('[CLEANUP] Server stop warning:', err);
  }
}

async function runTests() {
  console.log('>>> [TEST] Starting Serverfull Integration Tests...');

  initNodeGlobals();

  const testDir = path.join(process.cwd(), 'temp_test_data');
  if (fs.existsSync(testDir)) {
    fs.rmSync(testDir, { recursive: true, force: true });
  }
  fs.mkdirSync(testDir, { recursive: true });

  const testDbPath = path.join(testDir, 'test_dns_worker.sqlite');

  console.log('>>> [TEST] Testing SQLite D1 & Migrations...');
  const db = initServerfullDb(testDbPath);

  const now = Math.floor(Date.now() / 1000);
  await db.prepare('INSERT INTO users (id, username, hashed_password, role, created_at) VALUES (?, ?, ?, ?, ?)')
    .bind('user1', 'admin', 'dummy_hash', 'admin', now).run();

  const profileSettings = JSON.stringify({
    upstream: ['https://security.cloudflare-dns.com/dns-query'],
    default_policy: 'ALLOW',
    log_retention_days: 7,
    ecs: { enabled: true, use_client_ip: true }
  });

  await db.prepare('INSERT INTO profiles (id, name, settings, owner_id, profile_key, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .bind('prof1', 'Default Profile', profileSettings, 'user1', LEGACY_PROFILE_KEY, now, now).run();

  assert.match(STRONG_AP_TOKEN, /^[a-zA-Z0-9]{26,32}$/, 'Public DoH fixture token must be 26-32 alphanumeric');
  await db.prepare('INSERT INTO access_points (id, owner_id, profile_id, name, token, device_type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
    .bind('ap1', 'user1', 'prof1', 'Fixture AP', STRONG_AP_TOKEN, 'other_device', now, now).run();

  await db.prepare('INSERT INTO rules (profile_id, type, pattern, record_type) VALUES (?, ?, ?, ?)')
    .bind('prof1', 'BLOCK', 'ad.test.com', 'A').run();

  console.log('>>> [TEST] Testing ListBloomModel & ProfileBloomModel BLOB bindings...');
  const listBloomModel = new ListBloomModel(db as any);
  const profileBloomModel = new ProfileBloomModel(db as any);

  const listRes = await db.prepare('INSERT INTO lists (profile_id, url, enabled) VALUES (?, ?, ?)')
    .bind('prof1', 'https://test-list.local/domains.txt', 1).run();
  const listId = Number(listRes.meta.last_row_id);

  const testBloom = BloomFilter.create(1000, 0.001);
  testBloom.add('blocked-by-filter.example');
  const bloomBuf = testBloom.toUint8Array().buffer as ArrayBuffer;

  const upsertSuccess = await listBloomModel.upsertListBloom(listId, bloomBuf, now);
  assert.strictEqual(upsertSuccess, true, 'upsertListBloom must succeed with ArrayBuffer chunk data');

  const loadedBloomBuf = await listBloomModel.getListBloom(listId);
  assert.ok(loadedBloomBuf !== null, 'getListBloom must retrieve the saved bloom filter');
  const restoredBloom = BloomFilter.fromUint8Array(new Uint8Array(loadedBloomBuf!));
  assert.strictEqual(restoredBloom.test('blocked-by-filter.example'), true, 'Restored bloom filter must contain added domain');
  assert.strictEqual(restoredBloom.test('allowed.example'), false, 'Restored bloom filter must not contain unadded domain');

  const stagingSuccess = await profileBloomModel.upsertStagingBloom('prof1', bloomBuf, now);
  assert.strictEqual(stagingSuccess, true, 'upsertStagingBloom must succeed with ArrayBuffer');

  const promoteSuccess = await profileBloomModel.promoteStagingToActive('prof1', now);
  assert.strictEqual(promoteSuccess, true, 'promoteStagingToActive must succeed');

  const activeProfileBloom = await profileBloomModel.getProfileBloom('prof1');
  assert.ok(activeProfileBloom !== null, 'getProfileBloom must retrieve promoted bloom filter');
  assert.strictEqual(activeProfileBloom instanceof ArrayBuffer, true, 'getProfileBloom must return an ArrayBuffer for D1 parity');
  const restoredProfileBloom = BloomFilter.fromUint8Array(new Uint8Array(activeProfileBloom!));
  assert.strictEqual(restoredProfileBloom.test('blocked-by-filter.example'), true);
  console.log('>>> [TEST] SUCCESS: BLOB binding and Bloom Filter operations verified on SQLite D1!');

  console.log('>>> [TEST] Database seeded successfully.');

  console.log('>>> [TEST] Generating self-signed TLS cert for DoT...');
  const tlsKeyPath = path.join(testDir, 'dot_test_key.pem');
  const tlsCertPath = path.join(testDir, 'dot_test_cert.pem');

  const fixtureKeyPath = path.join(__dirname, 'fixtures', 'tls', 'test_key.pem');
  const fixtureCertPath = path.join(__dirname, 'fixtures', 'tls', 'test_cert.pem');

  if (fs.existsSync(fixtureKeyPath) && fs.existsSync(fixtureCertPath)) {
    fs.copyFileSync(fixtureKeyPath, tlsKeyPath);
    fs.copyFileSync(fixtureCertPath, tlsCertPath);
  } else {
    let opensslBin = 'openssl';
    if (process.platform === 'win32') {
      const gitOpenssl = 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe';
      if (fs.existsSync(gitOpenssl)) {
        opensslBin = `"${gitOpenssl}"`;
      }
    }

    execSync(`${opensslBin} req -x509 -newkey rsa:2048 -nodes -sha256 -keyout "${tlsKeyPath}" -out "${tlsCertPath}" -days 1 -subj "/CN=*.dns.local" -addext "subjectAltName=DNS:*.dns.local,DNS:dns.local"`, {
      stdio: 'ignore'
    });
  }

  const tlsCa = fs.readFileSync(tlsCertPath);
  const accessFixture: AccessFixture = await getAccessFixture();
  const restoreJwksFetch = accessFixture.installJwksFetchStub();
  const accessJwt = await accessFixture.signJwt();

  const env: Env = {
    DB: db,
    ASSETS: null as any,
    JWT_SECRET: 'test_jwt_secret_serverfull_suite_000000',
    FAIL_OPEN_UPSTREAM: 'https://security.cloudflare-dns.com/dns-query',
    SERVERFULL_DEFAULT_PROFILE_KEY: LEGACY_PROFILE_KEY,
    SERVERFULL_DOT_DOMAIN: 'dns.local',
    DATABASE_SERVICE: 'File',
    PUBLIC_DOH_ORIGIN,
    ADMIN_WEB_ORIGIN
  };
  accessFixture.applyEnv(env as unknown as Record<string, unknown>);
  assert.strictEqual(env.PUBLIC_DOH_ORIGIN, PUBLIC_DOH_ORIGIN);
  assert.strictEqual(env.ADMIN_WEB_ORIGIN, ADMIN_WEB_ORIGIN);
  assert.strictEqual(env.CF_ACCESS_TEAM_DOMAIN, accessFixture.team);
  assert.match(String(env.CF_ACCESS_AUD || ''), /^[a-f0-9]{64}$/i, 'Access AUD fixture must be 64 hex characters');
  assert.strictEqual(env.TRUSTED_PROXIES, undefined, 'LAN addresses must not be implicitly listed as trusted proxies');

  const UDP_TEST_PORT = 15353;
  const DOT_TEST_PORT = 18853;
  const HTTP_TEST_PORT = 23300;
  const HTTPS_TEST_PORT = 24443;

  let udpServer: UdpDnsServer | null = null;
  let unauthUdpServer: UdpDnsServer | null = null;
  let dotServer: DotDnsServer | null = null;
  let httpServer: HttpServer | null = null;
  let httpsServer: HttpsServer | null = null;
  let httpSectionPassed = false;

  try {
    httpServer = new HttpServer({
      port: HTTP_TEST_PORT,
      host: '127.0.0.1',
      env
    });
    await withTimeout(httpServer.start(), 8_000, 'HTTP server start');

    httpsServer = new HttpsServer({
      port: HTTPS_TEST_PORT,
      host: '127.0.0.1',
      certPath: tlsCertPath,
      keyPath: tlsKeyPath,
      env
    });
    await withTimeout(httpsServer.start(), 8_000, 'HTTPS server start');

    console.log('\n>>> [TEST C] Testing HTTP admin origin /api/clientinfo behind trusted HTTPS proxy headers...');
    const missingHostRes = await loopbackRequest({
      protocol: 'http',
      port: HTTP_TEST_PORT,
      path: '/api/clientinfo'
    });
    if (missingHostRes.status !== 404) {
      throw new Error(`Requests without admin Host/XFP/Access must not enter the management origin, got ${missingHostRes.status}`);
    }

    const missingAccessRes = await loopbackRequest({
      protocol: 'http',
      port: HTTP_TEST_PORT,
      path: '/api/clientinfo',
      headers: adminProxyHeaders(null)
    });
    if (missingAccessRes.status !== 403) {
      throw new Error(`Admin origin without Access JWT must return 403, got ${missingAccessRes.status}: ${missingAccessRes.body.toString('utf8')}`);
    }

    const httpRes = await loopbackRequest({
      protocol: 'http',
      port: HTTP_TEST_PORT,
      path: '/api/clientinfo',
      headers: adminProxyHeaders(accessJwt)
    });
    console.log('>>> [TEST C] HTTP status:', httpRes.status);
    const clientInfoJson = JSON.parse(httpRes.body.toString('utf8')) as Record<string, any>;
    console.log('>>> [TEST C] ClientInfo response:', clientInfoJson);
    if (httpRes.status !== 200) {
      throw new Error(`Expected HTTP 200 from /api/clientinfo, got ${httpRes.status}: ${httpRes.body.toString('utf8')}`);
    }
    if (clientInfoJson.dotDomain !== 'dns.local') {
      throw new Error(`Expected clientInfo.dotDomain to be 'dns.local', got ${clientInfoJson.dotDomain}`);
    }
    if (clientInfoJson.country !== 'Private Network' || clientInfoJson.countryCode !== 'LAN') {
      throw new Error(`Expected Private Network location for 127.0.0.1, got: ${JSON.stringify(clientInfoJson)}`);
    }
    if (clientInfoJson.ip !== '127.0.0.1') {
      throw new Error(`Expected loopback client IP when no forwarded client header is present, got ${clientInfoJson.ip}`);
    }

    const proxyXffRes = await loopbackRequest({
      protocol: 'http',
      port: HTTP_TEST_PORT,
      path: '/api/clientinfo',
      headers: adminProxyHeaders(accessJwt, { 'X-Forwarded-For': '203.0.113.195, 127.0.0.1' })
    });
    const proxyXffJson = JSON.parse(proxyXffRes.body.toString('utf8')) as Record<string, any>;
    if (proxyXffJson.ip !== '203.0.113.195') {
      throw new Error(`Expected client IP 203.0.113.195 from X-Forwarded-For via trusted loopback proxy, got ${proxyXffJson.ip}`);
    }

    const proxyRealIpRes = await loopbackRequest({
      protocol: 'http',
      port: HTTP_TEST_PORT,
      path: '/api/clientinfo',
      headers: adminProxyHeaders(accessJwt, { 'X-Real-IP': '198.51.100.22' })
    });
    const proxyRealIpJson = JSON.parse(proxyRealIpRes.body.toString('utf8')) as Record<string, any>;
    if (proxyRealIpJson.ip !== '198.51.100.22') {
      throw new Error(`Expected client IP 198.51.100.22 from X-Real-IP via trusted loopback proxy, got ${proxyRealIpJson.ip}`);
    }

    const proxyPublicRes = await loopbackRequest({
      protocol: 'http',
      port: HTTP_TEST_PORT,
      path: '/api/clientinfo',
      headers: adminProxyHeaders(accessJwt, { 'X-Real-IP': '1.1.1.1' })
    });
    const proxyPublicJson = JSON.parse(proxyPublicRes.body.toString('utf8')) as Record<string, any>;
    if (proxyPublicJson.ip !== '1.1.1.1') {
      throw new Error(`Expected client IP 1.1.1.1 from X-Real-IP, got ${proxyPublicJson.ip}`);
    }
    if (!proxyPublicJson.country || proxyPublicJson.country === 'UNKNOWN') {
      console.warn(`[TEST C] Note: External GeoIP provider (ipwho.is) unreachable on current network environment.`);
    }

    console.log('>>> [TEST C] SUCCESS: HTTP admin origin, Access JWT, reverse-proxy client IP, and GeoIP resolution works!');

    console.log('\n>>> [TEST D] Testing HTTPS admin origin /api/clientinfo with fixture CA trust...');
    const httpsRes = await loopbackRequest({
      protocol: 'https',
      port: HTTPS_TEST_PORT,
      path: '/api/clientinfo',
      tlsCa,
      headers: adminProxyHeaders(accessJwt)
    });
    console.log('>>> [TEST D] HTTPS status:', httpsRes.status);
    const httpsClientInfo = JSON.parse(httpsRes.body.toString('utf8')) as Record<string, any>;
    if (httpsRes.status !== 200) {
      throw new Error(`Expected HTTPS 200 from /api/clientinfo, got ${httpsRes.status}: ${httpsRes.body.toString('utf8')}`);
    }
    if (httpsClientInfo.dotDomain !== 'dns.local') {
      throw new Error(`Expected HTTPS clientInfo.dotDomain to be 'dns.local', got ${httpsClientInfo.dotDomain}`);
    }

    console.log('>>> [TEST D] Testing native HTTP/2 connection to HTTPS admin origin...');
    const h2Res = await withTimeout(new Promise<{ status: number; body: string }>((resolve, reject) => {
      const h2Session = http2.connect(`https://127.0.0.1:${HTTPS_TEST_PORT}`, {
        ...tlsFixtureOptions(tlsCa)
      });
      const cleanupH2 = () => {
        try { h2Session.close(); } catch {}
        try { h2Session.destroy(); } catch {}
      };
      h2Session.on('error', (err) => {
        cleanupH2();
        reject(err);
      });
      const req = h2Session.request({
        ':path': '/api/clientinfo',
        ':authority': ADMIN_HOST,
        'x-forwarded-proto': 'https',
        'cf-access-jwt-assertion': accessJwt
      });
      let status = 0;
      let data = '';
      req.on('response', (headers) => {
        status = Number(headers[':status']) || 0;
      });
      req.on('data', (c) => data += c);
      req.on('end', () => {
        cleanupH2();
        resolve({ status, body: data });
      });
      req.on('error', (err) => {
        cleanupH2();
        reject(err);
      });
      req.end();
    }), REQUEST_TIMEOUT_MS, 'HTTP/2 /api/clientinfo');
    if (h2Res.status !== 200) {
      throw new Error(`Expected HTTP/2 200 from /api/clientinfo, got ${h2Res.status}: ${h2Res.body}`);
    }
    console.log('>>> [TEST D] SUCCESS: Native HTTP/2 connection with admin authority and Access JWT succeeded!');

    console.log('>>> [TEST D] Testing public HTTPS DoH with a bound strong Access Point token...');
    const h1DohRes = await loopbackRequest({
      protocol: 'https',
      port: HTTPS_TEST_PORT,
      path: `/${STRONG_AP_TOKEN}?dns=${DOH_DNS_QUERY}`,
      tlsCa,
      timeoutMs: DOH_TIMEOUT_MS,
      headers: publicDohHeaders()
    });
    const h1DohType = String(h1DohRes.headers['content-type'] || '');
    if (h1DohRes.status !== 200 || !h1DohType.includes('application/dns-message')) {
      throw new Error(`Expected public HTTP/1.1 DoH to be served without Access (200 application/dns-message), got ${h1DohRes.status} ${h1DohType}: ${h1DohRes.body.toString('utf8')}`);
    }
    if (h1DohRes.body.length < 12 || h1DohRes.body.readUInt16BE(0) !== 0) {
      throw new Error(`Expected a DNS response echoing query id 0 for HTTP/1.1 DoH request, got ${h1DohRes.body.length} bytes`);
    }

    const legacyPublicDohRes = await loopbackRequest({
      protocol: 'https',
      port: HTTPS_TEST_PORT,
      path: `/${LEGACY_PROFILE_KEY}?dns=${DOH_DNS_QUERY}`,
      tlsCa,
      headers: publicDohHeaders()
    });
    if (legacyPublicDohRes.status !== 404) {
      throw new Error(`Legacy profile key ${LEGACY_PROFILE_KEY} must not be accepted as a public DoH token, got ${legacyPublicDohRes.status}`);
    }

    const unknownPublicRes = await loopbackRequest({
      protocol: 'https',
      port: HTTPS_TEST_PORT,
      path: '/api/clientinfo',
      tlsCa,
      headers: publicDohHeaders({ Accept: 'application/json' })
    });
    if (unknownPublicRes.status !== 404) {
      throw new Error(`Public DoH origin /api/clientinfo must return 404, got ${unknownPublicRes.status}`);
    }

    const unknownPublicRootRes = await loopbackRequest({
      protocol: 'https',
      port: HTTPS_TEST_PORT,
      path: '/',
      tlsCa,
      headers: publicDohHeaders({ Accept: 'text/html' })
    });
    if (unknownPublicRootRes.status !== 404) {
      throw new Error(`Public DoH origin / must return 404, got ${unknownPublicRootRes.status}`);
    }

    const unsupportedDnsQueryRes = await loopbackRequest({
      protocol: 'https',
      port: HTTPS_TEST_PORT,
      path: `/dns-query?dns=${DOH_DNS_QUERY}`,
      tlsCa,
      headers: publicDohHeaders()
    });
    const unsupportedType = String(unsupportedDnsQueryRes.headers['content-type'] || '');
    if (unsupportedDnsQueryRes.status === 505 || unsupportedType.includes('application/dns-message')) {
      throw new Error(`/dns-query must NOT be routed as a DoH endpoint (got status ${unsupportedDnsQueryRes.status})`);
    }
    if (unsupportedDnsQueryRes.status !== 404) {
      throw new Error(`/dns-query on the public DoH origin must return 404, got ${unsupportedDnsQueryRes.status}`);
    }
    console.log('>>> [TEST D] SUCCESS: Public DoH uses the bound strong AP token, does not require Access, and rejects unknown public paths!');

    console.log('\n>>> [TEST D2] Testing admin /api/resolve and /api/geoip APIs...');
    const publicResolveRes = await loopbackRequest({
      protocol: 'http',
      port: HTTP_TEST_PORT,
      path: '/api/resolve?name=1.1.1.1',
      headers: {
        Host: PUBLIC_DOH_HOST,
        'X-Forwarded-Proto': 'https'
      }
    });
    if (publicResolveRes.status !== 404) {
      throw new Error(`Public DoH origin /api/resolve must return 404, got ${publicResolveRes.status}`);
    }

    const missingAccessResolveRes = await loopbackRequest({
      protocol: 'http',
      port: HTTP_TEST_PORT,
      path: '/api/resolve?name=1.1.1.1',
      headers: adminProxyHeaders(null)
    });
    if (missingAccessResolveRes.status !== 403) {
      throw new Error(`Admin /api/resolve without Access JWT must return 403, got ${missingAccessResolveRes.status}`);
    }

    const resolveIpRes = await loopbackRequest({
      protocol: 'http',
      port: HTTP_TEST_PORT,
      path: '/api/resolve?name=1.1.1.1',
      headers: adminProxyHeaders(accessJwt)
    });
    if (resolveIpRes.status !== 200) {
      throw new Error(`Expected HTTP 200 from /api/resolve, got ${resolveIpRes.status}: ${resolveIpRes.body.toString('utf8')}`);
    }
    const resolveIpJson = JSON.parse(resolveIpRes.body.toString('utf8')) as { ipv4: string[]; ipv6: string[] };
    if (!resolveIpJson.ipv4.includes('1.1.1.1')) {
      throw new Error(`Expected /api/resolve to recognize 1.1.1.1, got: ${JSON.stringify(resolveIpJson)}`);
    }

    const geoipLocalRes = await loopbackRequest({
      protocol: 'http',
      port: HTTP_TEST_PORT,
      path: '/api/geoip?ip=127.0.0.1',
      headers: adminProxyHeaders(accessJwt)
    });
    if (geoipLocalRes.status !== 200) {
      throw new Error(`Expected HTTP 200 from /api/geoip, got ${geoipLocalRes.status}: ${geoipLocalRes.body.toString('utf8')}`);
    }
    const geoipLocalJson = JSON.parse(geoipLocalRes.body.toString('utf8')) as { success: boolean; country: string };
    if (!geoipLocalJson.success || geoipLocalJson.country !== 'Private Network') {
      throw new Error(`Expected private network geoip for 127.0.0.1, got: ${JSON.stringify(geoipLocalJson)}`);
    }
    console.log('>>> [TEST D2] SUCCESS: admin /api/resolve and /api/geoip require Access and stay unavailable on the public origin!');

    console.log('\n>>> [TEST E] Testing Auth Refresh, Secure cookies behind trusted HTTPS proxy, and RTR Grace Window...');
    const { createSession } = await import('../src/lib/auth');
    const { refreshToken } = await createSession(env, 'user1', '127.0.0.1', 'Serverfull-Test-Agent', 0.0, 0.0, false);
    const csrfToken = crypto.randomUUID();
    const refreshHeaders = adminProxyHeaders(accessJwt, {
      Cookie: `auth_refresh=${refreshToken}; csrf_token=${csrfToken}`,
      'X-CSRF-Token': csrfToken
    });

    const refreshRes1 = await loopbackRequest({
      protocol: 'http',
      port: HTTP_TEST_PORT,
      path: '/api/auth/refresh',
      method: 'POST',
      headers: refreshHeaders
    });

    console.log('>>> [TEST E] HTTP refresh status:', refreshRes1.status);
    if (refreshRes1.status !== 200) {
      throw new Error(`Expected HTTP 200 from /api/auth/refresh, got ${refreshRes1.status}: ${refreshRes1.body.toString('utf8')}`);
    }

    const refreshJson1 = JSON.parse(refreshRes1.body.toString('utf8')) as Record<string, any>;
    if (!refreshJson1.accessToken) {
      throw new Error(`Expected accessToken in refresh response, got: ${JSON.stringify(refreshJson1)}`);
    }

    const rawSetCookie = refreshRes1.setCookie.join('\n');
    if (!rawSetCookie) {
      throw new Error('Refresh response behind a trusted HTTPS proxy must emit Set-Cookie');
    }
    const cookiesMissingSecure = refreshRes1.setCookie.filter((cookie) => !cookieHasSecureFlag(cookie));
    if (cookiesMissingSecure.length > 0) {
      throw new Error(
        `Trusted HTTPS proxy refresh cookies must keep the Secure flag; the HTTP adapter appears to have stripped Secure. Affected cookie count: ${cookiesMissingSecure.length}`
      );
    }
    console.log('>>> [TEST E] SUCCESS: Refresh behind trusted HTTPS proxy returns 200 and keeps Secure cookies!');

    console.log('>>> [TEST E] Testing RTR Concurrency Grace Window (simulating in-flight parallel refresh)...');
    const refreshRes2 = await loopbackRequest({
      protocol: 'http',
      port: HTTP_TEST_PORT,
      path: '/api/auth/refresh',
      method: 'POST',
      headers: refreshHeaders
    });

    console.log('>>> [TEST E] Parallel refresh status:', refreshRes2.status);
    if (refreshRes2.status !== 200) {
      throw new Error(`Expected HTTP 200 within RTR grace period, got ${refreshRes2.status}: ${refreshRes2.body.toString('utf8')}`);
    }
    console.log('>>> [TEST E] SUCCESS: RTR Concurrency Grace Window prevented 401 session invalidation!');
    httpSectionPassed = true;

    console.log('\n>>> [TEST A] Starting trusted raw UDP/DoT listeners with legacy profile key...');
    udpServer = new UdpDnsServer({
      port: UDP_TEST_PORT,
      host: '127.0.0.1',
      defaultProfileKey: LEGACY_PROFILE_KEY,
      env
    });
    await udpServer.start();

    dotServer = new DotDnsServer({
      port: DOT_TEST_PORT,
      host: '127.0.0.1',
      tlsKeyPath,
      tlsCertPath,
      dotDomain: 'dns.local',
      defaultProfileKey: LEGACY_PROFILE_KEY,
      env
    });
    await dotServer.start();

    console.log('\n>>> [TEST A] Testing UDP DNS Resolution (dns_worker TXT)...');
    const udpRes = await udpQuery(UDP_TEST_PORT, buildDNSQuery('dns_worker', 'TXT'), 'UDP dns_worker TXT');
    const udpAnswers = parseDNSAnswer(new Uint8Array(udpRes));
    console.log('>>> [TEST A] UDP Answers received:', udpAnswers);
    if (udpAnswers.length === 0 || !udpAnswers[0].data.includes('prof1')) {
      throw new Error(`Expected UDP TXT response containing 'prof1', got: ${JSON.stringify(udpAnswers)}`);
    }
    console.log('>>> [TEST A] SUCCESS: Classic UDP DNS with configured defaultProfileKey works!');

    console.log('\n>>> [TEST A2] Testing Unauthenticated UDP DNS (Fallback to FAIL_OPEN_UPSTREAM)...');
    const UDP_UNAUTH_PORT = 15354;
    const unauthEnv: Env = {
      ...env,
      SERVERFULL_DEFAULT_PROFILE_KEY: undefined
    };
    unauthUdpServer = new UdpDnsServer({
      port: UDP_UNAUTH_PORT,
      host: '127.0.0.1',
      defaultProfileKey: undefined,
      env: unauthEnv
    });
    await unauthUdpServer.start();

    const unauthRes = await udpQuery(UDP_UNAUTH_PORT, buildDNSQuery('dns_worker', 'TXT'), 'Unauthenticated UDP dns_worker TXT');
    await unauthUdpServer.stop();
    unauthUdpServer = null;

    const unauthAnswers = parseDNSAnswer(new Uint8Array(unauthRes));
    console.log('>>> [TEST A2] Unauthenticated UDP Answers received:', unauthAnswers);
    if (unauthAnswers.length === 0 || !unauthAnswers[0].data.includes('default')) {
      throw new Error(`Expected UDP TXT response containing 'default', got: ${JSON.stringify(unauthAnswers)}`);
    }
    if (unauthAnswers[0].data.includes('prof1')) {
      throw new Error(`CRITICAL: Unauthenticated UDP request hijacked user profile 'prof1'!`);
    }
    console.log('>>> [TEST A2] SUCCESS: Unauthenticated UDP DNS safely falls back to FAIL_OPEN_UPSTREAM without hijacking user profile!');

    console.log('\n>>> [TEST B] Testing DoT over TLS with SNI: testkey123.dns.local (Blocked domain: ad.test.com A)...');
    const dotQueryPacket = buildDNSQuery('ad.test.com', 'A');
    const dotFrame = Buffer.allocUnsafe(2 + dotQueryPacket.length);
    dotFrame.writeUInt16BE(dotQueryPacket.length, 0);
    dotFrame.set(dotQueryPacket, 2);

    const dotRes = await withTimeout(new Promise<Buffer>((resolve, reject) => {
      const tlsSocket = tls.connect({
        host: '127.0.0.1',
        port: DOT_TEST_PORT,
        servername: 'testkey123.dns.local',
        ca: tlsCa,
        rejectUnauthorized: true,
        checkServerIdentity: (_host, cert) => tls.checkServerIdentity('testkey123.dns.local', cert)
      }, () => {
        tlsSocket.write(dotFrame);
      });

      let dotBuffer = Buffer.alloc(0);
      tlsSocket.on('data', (chunk) => {
        dotBuffer = Buffer.concat([dotBuffer, chunk]);
        if (dotBuffer.length >= 2) {
          const len = dotBuffer.readUInt16BE(0);
          if (dotBuffer.length >= 2 + len) {
            resolve(dotBuffer.subarray(2, 2 + len));
            tlsSocket.end();
          }
        }
      });

      tlsSocket.on('error', reject);
    }), REQUEST_TIMEOUT_MS, 'DoT query');

    const dotAnswers = parseDNSAnswer(new Uint8Array(dotRes));
    console.log('>>> [TEST B] DoT Blocked Answers received:', dotAnswers);
    if (dotAnswers.length === 0 || dotAnswers[0].data !== '0.0.0.0') {
      throw new Error(`Expected 0.0.0.0 for blocked ad.test.com, got: ${JSON.stringify(dotAnswers)}`);
    }
    console.log('>>> [TEST B] SUCCESS: DoT with SNI Profile Routing works!');
  } catch (err) {
    if (httpSectionPassed) {
      console.error('>>> [TEST] HTTP/HTTPS hybrid, Access, DoH, and cookie checks passed before the failure below.');
    }
    throw err;
  } finally {
    console.log('\n>>> [CLEANUP] Stopping servers...');
    restoreJwksFetch();
    await stopIfStarted(unauthUdpServer);
    await stopIfStarted(udpServer);
    await stopIfStarted(dotServer);
    await stopIfStarted(httpServer);
    await stopIfStarted(httpsServer);
    const { flushLogBatch } = await import('../src/pipeline/logBatcher');
    try { await flushLogBatch(env); } catch {}
    try { db.rawDb.close(); } catch {}
    try { fs.rmSync(testDir, { recursive: true, force: true }); } catch {}
  }

  console.log('\n======================================================');
  console.log('      ALL SERVERFULL INTEGRATION TESTS PASSED!        ');
  console.log('======================================================');
}

runTests().then(() => {
  process.exit(0);
}).catch((err) => {
  console.error('\n[FATAL TEST FAILURE]:', err);
  process.exit(1);
});
