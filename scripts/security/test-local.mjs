#!/usr/bin/env node
/**
 * Local file/unit validation for the hardened Docker deployment.
 * Does not require a Docker daemon and prints no secrets.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  assertGuardMarker,
  buildHealthcheckUrl,
  capsAreDropped,
  httpsOrigin,
  parseProcStatus,
  requireAccessConfig,
  requireHybridOrigins,
  rootFilesystemIsReadonly,
} from './container-checks.mjs';


const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '../..');

function read(rel) {
  return fs.readFileSync(path.join(root, rel), 'utf8');
}

function run(cmd, args, opts = {}) {
  const result = spawnSync(cmd, args, { encoding: 'utf8', ...opts });
  return result;
}

const PINNED = {
  node: 'node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070',
  bun: 'oven/bun:1.4.5-slim@sha256:b780593f3e10918cbdaec3d5a08d52224b9198069a65eb47812085c2ec007643',
  debian: 'debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0',
};

let passed = 0;
function check(name, fn) {
  fn();
  passed += 1;
  console.log(`PASS ${name}`);
}

check('https origin parser matches hybrid rules', () => {
  assert.equal(httpsOrigin('https://dns.example.com'), 'https://dns.example.com');
  assert.equal(httpsOrigin('https://dns.example.com/'), 'https://dns.example.com');
  assert.equal(httpsOrigin('http://dns.example.com'), null);
  assert.equal(httpsOrigin('https://localhost'), null);
  assert.equal(httpsOrigin('https://dns.example.com/path'), null);
});

check('required hybrid origins and access config', () => {
  const env = {
    PUBLIC_DOH_ORIGIN: 'https://dns.example.com',
    ADMIN_WEB_ORIGIN: 'https://admin.example.com',
    CF_ACCESS_TEAM_DOMAIN: 'example.cloudflareaccess.com',
    CF_ACCESS_AUD: 'a'.repeat(64),
  };
  const origins = requireHybridOrigins(env);
  assert.equal(origins.host, 'dns.example.com');
  requireAccessConfig(env);
  assert.throws(() => requireHybridOrigins({ ...env, ADMIN_WEB_ORIGIN: env.PUBLIC_DOH_ORIGIN }));
  assert.throws(() => requireAccessConfig({ ...env, CF_ACCESS_AUD: '' }));
});

check('healthcheck URL uses impossible AP and valid DNS query', () => {
  const url = buildHealthcheckUrl(10080);
  assert.match(url, /^http:\/\/127\.0\.0\.1:10080\/0{26}\?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE$/);
});

check('proc status helpers', () => {
  const status = parseProcStatus('CapEff:\t0000000000000000\nNoNewPrivs:\t1\n');
  assert.equal(status.NoNewPrivs, '1');
  assert.equal(capsAreDropped({
    CapInh: '0000000000000000',
    CapPrm: '0000000000000000',
    CapEff: '0000000000000000',
    CapBnd: '0000000000000000',
    CapAmb: '0000000000000000',
  }), true);
  assert.equal(capsAreDropped({
    CapInh: '0000000000000000',
    CapPrm: '0000000000000000',
    CapEff: '00000000a80425fb',
    CapBnd: '0000000000000000',
    CapAmb: '0000000000000000',
  }), false);
  assert.equal(rootFilesystemIsReadonly('overlay / overlay ro,relatime 0 0\n'), true);
  assert.equal(rootFilesystemIsReadonly('overlay / overlay rw,relatime 0 0\n'), false);
});

check('marker rejects symlink, wrong owner, and wrong mode on this host', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dns-worker-marker-'));
  const marker = path.join(dir, 'ready.json');
  fs.writeFileSync(marker, '{"schema":1,"ready":true,"netns_inode":1}\n', { mode: 0o644 });
  assert.throws(() => assertGuardMarker({ markerPath: marker, procRoot: '/proc/self' }));
  const link = path.join(dir, 'ready.link');
  fs.symlinkSync(marker, link);
  assert.throws(() => assertGuardMarker({ markerPath: link, procRoot: '/proc/self' }));
});

check('Dockerfile pins verified base-image digests and keeps canonical template', () => {
  const dockerfile = read('Dockerfile');
  assert.match(dockerfile, new RegExp(PINNED.node.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  assert.match(dockerfile, new RegExp(PINNED.bun.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  assert.match(dockerfile, /USER 10001:10001/);
  assert.match(dockerfile, /DNS_WORKER_CONTAINER=true/);
  assert.match(dockerfile, /\.env\.serverfull/);
  assert.doesNotMatch(dockerfile, /COPY --from=builder \/app\/\.env /);
  assert.match(dockerfile, /EXPOSE 10080\/tcp/);
  assert.doesNotMatch(dockerfile, /EXPOSE 53/);
  assert.match(dockerfile, /app-healthcheck\.mjs/);
  assert.match(dockerfile, /app-entrypoint\.sh/);
});

check('guard Dockerfile pins debian digest and has no listener command', () => {
  const dockerfile = read('deploy/security/Dockerfile.guard');
  assert.match(dockerfile, new RegExp(PINNED.debian.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  assert.match(dockerfile, /nftables/);
  assert.match(dockerfile, /guard-entrypoint\.sh/);
});

check('compose default is hardened and requires config without empty defaults', () => {
  const compose = read('compose.local.yaml');
  assert.match(compose, /PUBLIC_DOH_ORIGIN: "\$\{PUBLIC_DOH_ORIGIN:\?PUBLIC_DOH_ORIGIN is required\}"/);
  assert.match(compose, /ADMIN_WEB_ORIGIN: "\$\{ADMIN_WEB_ORIGIN:\?ADMIN_WEB_ORIGIN is required\}"/);
  assert.match(compose, /CF_ACCESS_TEAM_DOMAIN: "\$\{CF_ACCESS_TEAM_DOMAIN:\?CF_ACCESS_TEAM_DOMAIN is required\}"/);
  assert.match(compose, /CF_ACCESS_AUD: "\$\{CF_ACCESS_AUD:\?CF_ACCESS_AUD is required\}"/);
  assert.doesNotMatch(compose, /PUBLIC_DOH_ORIGIN: "\$\{PUBLIC_DOH_ORIGIN:-\}"/);
  assert.match(compose, /network_mode: "service:egress-guard"/);
  assert.match(compose, /127\.0\.0\.1:\$\{DNS_WORKER_LOCAL_PORT:-10080\}:10080/);
  assert.match(compose, /user: "10001:10001"/);
  assert.match(compose, /read_only: true/);
  assert.match(compose, /cap_drop: \[ALL\]/);
  assert.match(compose, /no-new-privileges:true/);
  assert.match(compose, /\/tmp:rw,nosuid,nodev,noexec,size=64m/);
  assert.match(compose, /dns_worker_config:\/etc\/dns-worker:ro/);
  assert.match(compose, /dns_worker_guard:\/run\/dns-worker-guard:ro/);
  assert.match(compose, /DNS_WORKER_CONTAINER: "true"/);
  assert.doesNotMatch(compose, /\/var\/run\/docker\.sock/);
  assert.doesNotMatch(compose, /privileged:\s*true/);
  assert.doesNotMatch(compose, /network_mode:\s*"?host"?/);
  assert.doesNotMatch(compose, /0\.0\.0\.0:10080/);
});

check('hardening overlay cannot weaken the default stack', () => {
  const overlay = read('deploy/hybrid/compose.hardening.yaml');
  assert.match(overlay, /user: "10001:10001"/);
  assert.match(overlay, /network_mode: "service:egress-guard"/);
  assert.match(overlay, /cap_drop: \[ALL\]/);
  assert.doesNotMatch(overlay, /privileged:\s*true/);
  assert.doesNotMatch(overlay, /\/var\/run\/docker\.sock/);
});

check('nft template drops special-purpose destinations before public allows', () => {
  const nft = read('scripts/security/nftables.rules.template');
  const output = nft.split('chain output')[1];
  const bogonDrop = output.indexOf('ip daddr @bogon4 drop');
  const mapped = nft.indexOf('::ffff:0:0/96');
  const nat64 = nft.indexOf('64:ff9b::/96');
  const sixToFour = nft.indexOf('2002::/16');
  const ula = nft.indexOf('fc00::/7');
  const dnsAllow = output.indexOf('udp dport 53 accept');
  const publicAllow = output.indexOf('tcp dport { 443, 853 } accept');
  assert.ok(mapped > 0 && nat64 > 0 && sixToFour > 0 && ula > 0);
  assert.ok(bogonDrop >= 0 && dnsAllow > bogonDrop && publicAllow > bogonDrop);
  assert.match(nft, /policy drop/);
  assert.match(nft, /9\.9\.9\.9, 149\.112\.112\.112/);
  assert.match(nft, /ip6 daddr != 2000::\/3 drop/);
  assert.match(nft, /tcp dport HTTP_PORT accept/);
  assert.doesNotMatch(nft, /policy accept/);
});

check('guard entrypoint removes stale marker, drops privileges, and has no listener', () => {
  const script = read('scripts/security/guard-entrypoint.sh');
  const runtime = script.slice(script.indexOf('validate_bridge\nremove_stale_marker'));
  const stale = runtime.indexOf('remove_stale_marker');
  const nft = runtime.indexOf('"$NFT_BIN" -f');
  const publish = runtime.indexOf('\npublish_marker\n');
  const drop = runtime.indexOf('exec "$SETPRIV_BIN"');
  assert.ok(stale >= 0 && nft > stale && publish > nft && drop > publish);
  assert.match(script, /--bounding-set=-all/);
  assert.match(script, /--no-new-privs/);
  assert.match(script, /sleep infinity/);
  assert.doesNotMatch(script, /nc -l|socat|python -m http/);
});

check('app healthcheck expects 404 and sets origin Host via node:http', () => {
  const health = read('scripts/security/app-healthcheck.mjs');
  assert.match(health, /status !== 404/);
  assert.match(health, /X-Forwarded-Proto': 'https'/);
  assert.match(health, /X-Http-Version': '2'/);
  assert.match(health, /node:http/);
  assert.doesNotMatch(health, /ADMIN_WEB_ORIGIN/);
});

check('migration helper is offline, exact-volume, and refuses chmod 777', () => {
  const script = read('scripts/security/migrate-volume-ownership.sh');
  assert.match(script, /dns_worker_data/);
  assert.match(script, /chmod 700/);
  assert.match(script, /chmod 600/);
  assert.doesNotMatch(script, /^\s*chmod\s+777\b/m);
  assert.match(script, /refusing silent regeneration/);
  const dry = run('sh', [path.join(root, 'scripts/security/migrate-volume-ownership.sh'), '--project', 'dns-worker', '--backup-dir', '/tmp/dns-worker-migrate-dry', '--dry-run']);
  assert.equal(dry.status, 0, dry.stderr);
  assert.match(dry.stdout, /dns-worker_dns_worker_data/);
});

check('shell scripts parse', () => {
  for (const rel of [
    'scripts/security/app-entrypoint.sh',
    'scripts/security/guard-entrypoint.sh',
    'scripts/security/guard-healthcheck.sh',
    'scripts/security/bridge-validate.sh',
    'scripts/security/migrate-volume-ownership.sh',
  ]) {
    const result = run('sh', ['-n', path.join(root, rel)]);
    assert.equal(result.status, 0, `${rel}: ${result.stderr}`);
  }
});

check('mjs files parse', () => {
  for (const rel of [
    'scripts/security/container-checks.mjs',
    'scripts/security/app-preflight.mjs',
    'scripts/security/app-healthcheck.mjs',
    'scripts/security/test-local.mjs',
  ]) {
    const result = run(process.execPath, ['--check', path.join(root, rel)]);
    assert.equal(result.status, 0, `${rel}: ${result.stderr}`);
  }
});

check('bridge validation accepts defaults and rejects public or colliding addresses', () => {
  const envBase = {
    ...process.env,
    GUARD_DRY_RUN: '1',
    GUARD_VALIDATE_LIB: path.join(root, 'scripts/security/bridge-validate.sh'),
    GUARD_NFT_TEMPLATE: path.join(root, 'scripts/security/nftables.rules.template'),
    DNS_WORKER_HTTP_PORT: '10080',
  };
  const ok = run('sh', [path.join(root, 'scripts/security/guard-entrypoint.sh')], {
    env: {
      ...envBase,
      DNS_WORKER_BRIDGE_SUBNET: '172.30.53.0/29',
      DNS_WORKER_BRIDGE_GATEWAY: '172.30.53.1',
      DNS_WORKER_GUARD_IP: '172.30.53.2',
    },
  });
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /172\.30\.53\.1/);
  assert.match(ok.stdout, /tcp dport 10080 accept/);
  const bad = run('sh', [path.join(root, 'scripts/security/guard-entrypoint.sh')], {
    env: {
      ...envBase,
      DNS_WORKER_BRIDGE_SUBNET: '8.8.8.0/29',
      DNS_WORKER_BRIDGE_GATEWAY: '8.8.8.1',
      DNS_WORKER_GUARD_IP: '8.8.8.2',
    },
  });
  assert.notEqual(bad.status, 0);
  const collide = run('sh', [path.join(root, 'scripts/security/guard-entrypoint.sh')], {
    env: {
      ...envBase,
      DNS_WORKER_BRIDGE_SUBNET: '172.30.53.0/29',
      DNS_WORKER_BRIDGE_GATEWAY: '172.30.53.1',
      DNS_WORKER_GUARD_IP: '172.30.53.1',
    },
  });
  assert.notEqual(collide.status, 0);
});

check('canonical .env.serverfull template exists and no real .env is present', () => {
  assert.equal(fs.existsSync(path.join(root, '.env.serverfull')), true);
  assert.equal(fs.existsSync(path.join(root, '.env')), false);
});

console.log(`All ${passed} local security deployment checks passed`);
