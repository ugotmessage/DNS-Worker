/**
 * Local contract tests for the offline volume ownership migration helper.
 * No Docker daemon, SSH, GitHub, or production host is required.
 * Prints no secret values.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const scriptPath = path.join(root, 'scripts/security/migrate-volume-ownership.sh');
const script = fs.readFileSync(scriptPath, 'utf8');

const STRONG_SECRET = 'offline-migration-fixture-secret-32+';

let passed = 0;
function check(name: string, fn: () => void) {
  fn();
  passed += 1;
  console.log(`PASS ${name}`);
}

function run(args: string[], extraEnv: NodeJS.ProcessEnv = {}) {
  return spawnSync('sh', [scriptPath, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...extraEnv },
  });
}

function mkTree() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'dns-worker-migrate-tree-'));
}

check('script is POSIX sh and rejects unsafe archive extraction', () => {
  const parsed = spawnSync('sh', ['-n', scriptPath], { encoding: 'utf8' });
  assert.equal(parsed.status, 0, parsed.stderr);
  assert.match(script, /PRAGMA integrity_check/);
  assert.match(script, /bun:sqlite/);
  assert.match(script, /node:sqlite/);
  assert.match(script, /dns-worker-local:dev/);
  assert.match(script, /\/usr\/local\/bin\/bun/);
  assert.match(script, /\/var\/lib\/dns-worker/);
  assert.match(script, /--network none/);
  assert.match(script, /--read-only/);
  assert.match(script, /--cap-drop ALL/);
  assert.match(script, /no-new-privileges:true/);
  assert.match(script, /debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0/);
  assert.match(script, /node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070/);
  assert.match(script, /docker ps -q --no-trunc/);
  assert.match(script, /refusing silent regeneration/);
  assert.match(script, /no automatic JWT rotation/);
  assert.match(script, /chmod 700/);
  assert.match(script, /chmod 600/);
  assert.match(script, /10001:10001/);
  assert.match(script, /shellquote/);
  assert.match(script, /"\$\{DATA_VOL\}:\/data:ro"/);
  assert.match(script, /"\$\{CONFIG_VOL\}:\/config:ro"/);
  assert.match(script, /"\$\{BACKUP_SET\}:\/backup/);
  assert.doesNotMatch(script, /^\s*chmod\s+777\b/m);
  assert.doesNotMatch(script, /\btar\s+(-[^\n]*x|--extract)/);
  assert.doesNotMatch(script, /docker compose -p/);
});

check('dry-run keeps the existing Compose volume names and absolute backup dir', () => {
  const dry = run(['--project', 'dns-worker', '--backup-dir', '/tmp/dns-worker-migrate-dry', '--dry-run']);
  assert.equal(dry.status, 0, dry.stderr);
  assert.match(dry.stdout, /dns-worker_dns_worker_data/);
  assert.match(dry.stdout, /dns-worker_dns_worker_config/);
  assert.match(dry.stdout, /dns-worker-local:dev/);
  assert.match(dry.stdout, /no automatic JWT rotation/);
});

check('relative backup directories and hostile image refs are refused', () => {
  const relative = run(['--project', 'dns-worker', '--backup-dir', 'relative-backups', '--dry-run']);
  assert.notEqual(relative.status, 0);
  assert.match(relative.stderr, /absolute path/);
  const colon = run(['--project', 'dns-worker', '--backup-dir', '/tmp/dns:worker', '--dry-run']);
  assert.notEqual(colon.status, 0);
  const image = run(['--project', 'dns-worker', '--backup-dir', '/tmp/dns-worker-migrate-dry', '--image', 'dns-worker-local:dev;id', '--dry-run']);
  assert.notEqual(image.status, 0);
  const project = run(['--project', 'dns worker', '--backup-dir', '/tmp/dns-worker-migrate-dry', '--dry-run']);
  assert.notEqual(project.status, 0);
});

check('inspect-tree accepts a regular data tree with a strong persistent secret', () => {
  const dir = mkTree();
  try {
    fs.writeFileSync(path.join(dir, 'dns_worker.sqlite'), 'placeholder-not-opened-by-inspect\n', { mode: 0o600 });
    fs.writeFileSync(path.join(dir, '.jwt_secret'), `${STRONG_SECRET}\n`, { mode: 0o600 });
    fs.writeFileSync(path.join(dir, 'dns-worker-snapshot-fixture.sqlite.zst'), 'encrypted-snapshot-bytes\n', { mode: 0o600 });
    fs.mkdirSync(path.join(dir, 'nested'), { mode: 0o700 });
    fs.writeFileSync(path.join(dir, 'nested', 'note.txt'), 'keep-content\n', { mode: 0o600 });
    const ok = run(['--inspect-tree', dir]);
    assert.equal(ok.status, 0, ok.stderr + ok.stdout);
    assert.match(ok.stdout, /inspect-tree ok/);
    assert.doesNotMatch(ok.stdout + ok.stderr, new RegExp(STRONG_SECRET));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

check('inspect-tree rejects symlink, hardlink, and special-file escape', () => {
  const symlinkDir = mkTree();
  const hardlinkDir = mkTree();
  const fifoDir = mkTree();
  try {
    fs.writeFileSync(path.join(symlinkDir, 'target.txt'), 'x\n');
    fs.symlinkSync(path.join(symlinkDir, 'target.txt'), path.join(symlinkDir, 'link.txt'));
    const symlink = run(['--inspect-tree', symlinkDir]);
    assert.notEqual(symlink.status, 0);
    assert.match(symlink.stderr, /symlink or special file/);

    fs.writeFileSync(path.join(hardlinkDir, 'a.txt'), 'shared\n');
    fs.linkSync(path.join(hardlinkDir, 'a.txt'), path.join(hardlinkDir, 'b.txt'));
    const hardlink = run(['--inspect-tree', hardlinkDir]);
    assert.notEqual(hardlink.status, 0);
    assert.match(hardlink.stderr, /hardlinked/);

    const fifo = path.join(fifoDir, 'pipe');
    const mk = spawnSync('mkfifo', [fifo], { encoding: 'utf8' });
    assert.equal(mk.status, 0, mk.stderr);
    const special = run(['--inspect-tree', fifoDir]);
    assert.notEqual(special.status, 0);
    assert.match(special.stderr, /symlink or special file/);
  } finally {
    fs.rmSync(symlinkDir, { recursive: true, force: true });
    fs.rmSync(hardlinkDir, { recursive: true, force: true });
    fs.rmSync(fifoDir, { recursive: true, force: true });
  }
});

check('inspect-tree refuses a database without a strong persistent secret and does not rotate keys', () => {
  const missing = mkTree();
  const weak = mkTree();
  try {
    fs.writeFileSync(path.join(missing, 'dns_worker.sqlite'), 'db\n', { mode: 0o600 });
    const noSecret = run(['--inspect-tree', missing]);
    assert.notEqual(noSecret.status, 0);
    assert.match(noSecret.stderr, /refusing silent regeneration/);
    assert.match(noSecret.stderr, /no automatic JWT rotation/);
    assert.equal(fs.existsSync(path.join(missing, '.jwt_secret')), false);

    fs.writeFileSync(path.join(weak, 'dns_worker.sqlite'), 'db\n', { mode: 0o600 });
    fs.writeFileSync(path.join(weak, '.jwt_secret'), 'too-short\n', { mode: 0o600 });
    const weakSecret = run(['--inspect-tree', weak]);
    assert.notEqual(weakSecret.status, 0);
    assert.match(weakSecret.stderr, /no automatic JWT rotation/);
    assert.equal(fs.readFileSync(path.join(weak, '.jwt_secret'), 'utf8'), 'too-short\n');
  } finally {
    fs.rmSync(missing, { recursive: true, force: true });
    fs.rmSync(weak, { recursive: true, force: true });
  }
});

check('offline SQLite copy can run PRAGMA integrity_check without opening the original WAL lock', () => {
  const dir = mkTree();
  const live = path.join(dir, 'dns_worker.sqlite');
  const copyDir = path.join(dir, 'offline-copy');
  fs.mkdirSync(copyDir, { mode: 0o700 });
  try {
    const db = new DatabaseSync(live);
    db.exec('PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t(v) VALUES (\'preserve-me\');');
    db.close();
    for (const name of ['dns_worker.sqlite', 'dns_worker.sqlite-wal', 'dns_worker.sqlite-shm']) {
      const src = path.join(dir, name);
      if (fs.existsSync(src)) fs.copyFileSync(src, path.join(copyDir, name));
    }
    const copied = new DatabaseSync(path.join(copyDir, 'dns_worker.sqlite'), { readOnly: true });
    const rows = copied.prepare('PRAGMA integrity_check').all() as Array<Record<string, unknown>>;
    copied.close();
    const value = rows[0] && (rows[0].integrity_check ?? Object.values(rows[0])[0]);
    assert.equal(rows.length, 1);
    assert.equal(value, 'ok');
    const liveCheck = new DatabaseSync(live, { readOnly: true });
    const liveRows = liveCheck.prepare('SELECT v FROM t').all() as Array<{ v: string }>;
    liveCheck.close();
    assert.equal(liveRows[0]?.v, 'preserve-me');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

console.log(`All ${passed} volume migration contract checks passed`);
