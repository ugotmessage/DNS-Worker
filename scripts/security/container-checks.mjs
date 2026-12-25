/**
 * Shared container preflight and health helpers.
 * No secret values are printed by these helpers.
 */

import fs from 'node:fs';
import path from 'node:path';

export const APP_UID = 10001;
export const APP_GID = 10001;
export const GUARD_MARKER_PATH = '/run/dns-worker-guard/ready.json';
export const DATA_DIR = '/var/lib/dns-worker';
export const CONFIG_DIR = '/etc/dns-worker';
export const DB_PATH = '/var/lib/dns-worker/dns_worker.sqlite';
export const JWT_SECRET_PATH = '/var/lib/dns-worker/.jwt_secret';
export const IMPOSSIBLE_AP = '00000000000000000000000000';
export const VALID_DNS_QUERY = 'AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE';

const HTTPS_ORIGIN_RE = /^https:\/\/[a-zA-Z0-9.-]+(?::[0-9]{1,5})?\/?$/;
const TEAM_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/i;
const AUD_RE = /^[a-f0-9]{64}$/i;

export function fail(message) {
  const err = new Error(message);
  err.preflight = true;
  throw err;
}

export function httpsOrigin(value) {
  if (typeof value !== 'string' || !HTTPS_ORIGIN_RE.test(value.trim())) return null;
  try {
    const u = new URL(value.trim());
    return u.protocol === 'https:' && u.hostname.includes('.') ? u.origin : null;
  } catch {
    return null;
  }
}

export function requireHybridOrigins(env = process.env) {
  const doh = httpsOrigin(env.PUBLIC_DOH_ORIGIN);
  const admin = httpsOrigin(env.ADMIN_WEB_ORIGIN);
  if (!doh) fail('PUBLIC_DOH_ORIGIN must be a distinct HTTPS origin');
  if (!admin) fail('ADMIN_WEB_ORIGIN must be a distinct HTTPS origin');
  if (doh === admin) fail('PUBLIC_DOH_ORIGIN and ADMIN_WEB_ORIGIN must be different HTTPS origins');
  return { doh, admin, host: new URL(doh).host };
}

export function requireAccessConfig(env = process.env) {
  const team = typeof env.CF_ACCESS_TEAM_DOMAIN === 'string' ? env.CF_ACCESS_TEAM_DOMAIN.trim() : '';
  const aud = typeof env.CF_ACCESS_AUD === 'string' ? env.CF_ACCESS_AUD.trim() : '';
  if (!team) fail('CF_ACCESS_TEAM_DOMAIN is required');
  if (!TEAM_DOMAIN_RE.test(team) || team.includes(' ')) fail('CF_ACCESS_TEAM_DOMAIN is malformed');
  if (!aud) fail('CF_ACCESS_AUD is required');
  if (!AUD_RE.test(aud)) fail('CF_ACCESS_AUD is malformed');
  return { teamDomainConfigured: true, audConfigured: true };
}

export function parseProcStatus(text) {
  const out = {};
  for (const line of String(text).split('\n')) {
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    out[line.slice(0, idx)] = line.slice(idx + 1).trim();
  }
  return out;
}

export function capsAreDropped(status) {
  const fields = ['CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'];
  return fields.every((name) => {
    const raw = status[name];
    if (typeof raw !== 'string' || !/^[0-9a-fA-F]+$/.test(raw)) return false;
    return /^0+$/.test(raw);
  });
}

export function readProcStatus(procRoot = '/proc/self') {
  return parseProcStatus(fs.readFileSync(path.join(procRoot, 'status'), 'utf8'));
}

export function assertUnprivilegedRuntime(options = {}) {
  const procRoot = options.procRoot || '/proc/self';
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  const gid = typeof process.getgid === 'function' ? process.getgid() : null;
  if (uid === 0 || gid === 0) fail('container process must not run as root');
  if (uid !== APP_UID || gid !== APP_GID) fail('container process must run as UID/GID 10001');

  const status = options.status || readProcStatus(procRoot);
  if (!capsAreDropped(status)) fail('container capabilities must be fully dropped');
  if (status.NoNewPrivs !== '1') fail('no-new-privileges must be enabled');
}

export function rootFilesystemIsReadonly(mountsText) {
  const lines = String(mountsText).split('\n');
  for (const line of lines) {
    if (!line.trim()) continue;
    const parts = line.split(' ');
    if (parts.length < 4) continue;
    const mountPoint = parts[1];
    const opts = parts[3].split(',');
    if (mountPoint === '/') return opts.includes('ro');
  }
  return false;
}

export function assertReadonlyRoot(options = {}) {
  const mountsPath = options.mountsPath || '/proc/mounts';
  const mountsText = options.mountsText ?? fs.readFileSync(mountsPath, 'utf8');
  if (!rootFilesystemIsReadonly(mountsText)) fail('root filesystem must be mounted read-only');
  const probe = options.writeProbePath || '/.dns-worker-ro-probe';
  try {
    fs.writeFileSync(probe, 'x');
    try { fs.unlinkSync(probe); } catch {}
    fail('root filesystem is writable');
  } catch (err) {
    if (err && err.preflight) throw err;
  }
}

export function lstatNoFollow(target) {
  return fs.lstatSync(target);
}

export function assertGuardMarker(options = {}) {
  const markerPath = options.markerPath || GUARD_MARKER_PATH;
  const procRoot = options.procRoot || '/proc/self';
  let st;
  try {
    st = lstatNoFollow(markerPath);
  } catch {
    fail('egress-guard attestation marker is missing');
  }
  if (st.isSymbolicLink()) fail('egress-guard attestation marker must not be a symlink');
  if (!st.isFile()) fail('egress-guard attestation marker must be a regular file');
  if (st.uid !== 0) fail('egress-guard attestation marker must be root-owned');
  if ((st.mode & 0o777) !== 0o444) fail('egress-guard attestation marker must be mode 0444');
  if (st.size <= 0 || st.size > 4096) fail('egress-guard attestation marker size is invalid');

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(markerPath, 'utf8'));
  } catch {
    fail('egress-guard attestation marker is not valid JSON');
  }
  if (!parsed || parsed.schema !== 1 || parsed.ready !== true) {
    fail('egress-guard attestation marker is incomplete');
  }
  const inode = Number(parsed.netns_inode);
  if (!Number.isInteger(inode) || inode <= 0) fail('egress-guard attestation marker netns inode is invalid');

  const nsPath = path.join(procRoot, 'ns/net');
  const liveInode = fs.statSync(nsPath).ino;
  if (liveInode !== inode) fail('egress-guard attestation netns inode mismatch');
  return parsed;
}

function modeBits(st) {
  return st.mode & 0o777;
}

export function assertDataVolume(options = {}) {
  const dataDir = options.dataDir || DATA_DIR;
  const dbPath = options.dbPath || DB_PATH;
  const secretPath = options.secretPath || JWT_SECRET_PATH;
  let dirStat;
  try {
    dirStat = lstatNoFollow(dataDir);
  } catch {
    fail('data volume is missing');
  }
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) fail('data volume must be a directory');
  if (dirStat.uid !== APP_UID || dirStat.gid !== APP_GID) {
    fail('data volume ownership is not UID/GID 10001; run the offline migration helper');
  }
  if (modeBits(dirStat) !== 0o700) fail('data volume must be mode 0700');
  try {
    fs.accessSync(dataDir, fs.constants.W_OK | fs.constants.R_OK | fs.constants.X_OK);
  } catch {
    fail('data volume is not writable by UID 10001; run the offline migration helper');
  }

  const dbExists = fs.existsSync(dbPath);
  const secretExists = fs.existsSync(secretPath);
  if (dbExists) {
    const dbStat = lstatNoFollow(dbPath);
    if (dbStat.isSymbolicLink() || !dbStat.isFile()) fail('database path must be a regular file');
    if (dbStat.uid !== APP_UID) fail('database file ownership is invalid; run the offline migration helper');
    if (modeBits(dbStat) !== 0o600) fail('database file must be mode 0600');
  }
  if (secretExists) {
    const secretStat = lstatNoFollow(secretPath);
    if (secretStat.isSymbolicLink() || !secretStat.isFile()) fail('JWT secret path must be a regular file');
    if (secretStat.uid !== APP_UID) fail('JWT secret ownership is invalid; run the offline migration helper');
    if (modeBits(secretStat) !== 0o600) fail('JWT secret file must be mode 0600');
  }
  if (dbExists && !secretExists && !(process.env.JWT_SECRET && process.env.JWT_SECRET.trim())) {
    fail('existing database is present without a persistent JWT secret; refusing silent regeneration');
  }
}

export function assertConfigMountReadonly(options = {}) {
  const configDir = options.configDir || CONFIG_DIR;
  let st;
  try {
    st = lstatNoFollow(configDir);
  } catch {
    fail('config mount is missing');
  }
  if (st.isSymbolicLink() || !st.isDirectory()) fail('config mount must be a directory');
  const mounts = fs.readFileSync('/proc/mounts', 'utf8').split('\n');
  if (!mounts.some(line => { const fields = line.split(' '); return fields[1] === configDir && fields[3]?.split(',').includes('ro'); })) fail('config directory must be an explicit read-only mount');
  const probe = path.join(configDir, '.dns-worker-ro-probe');
  try {
    fs.writeFileSync(probe, 'x');
    try { fs.unlinkSync(probe); } catch {}
    fail('config mount must be read-only');
  } catch (err) {
    if (err && err.preflight) throw err;
  }
}

export function assertRequiredRuntimeEnv(env = process.env) {
  if (env.DNS_WORKER_CONTAINER !== 'true') fail('DNS_WORKER_CONTAINER=true is required');
  requireHybridOrigins(env);
  requireAccessConfig(env);
}

export function buildHealthcheckUrl(port = 10080) {
  return `http://127.0.0.1:${port}/${IMPOSSIBLE_AP}?dns=${VALID_DNS_QUERY}`;
}
