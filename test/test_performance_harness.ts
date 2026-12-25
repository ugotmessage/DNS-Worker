/**
 * Offline smoke test for scripts/research performance harness.
 * No network / no production DB / no real tokens printed.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

async function main(): Promise<void> {
  console.log('>>> [PERF HARNESS] Offline smoke starting...');

  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dns-perf-smoke-'));
  const tag = 'smoke';
  const harness = path.join(REPO_ROOT, 'scripts', 'research', 'run_harness.ts');
  const tsxCli = path.join(REPO_ROOT, 'node_modules', 'tsx', 'dist', 'cli.mjs');

  const proc = spawn(process.execPath, [tsxCli, harness, '--smoke', '--out-dir', outDir, '--tag', tag], {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      PERF_SMOKE: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stdout = '';
  let stderr = '';
  proc.stdout?.on('data', (b) => {
    stdout += b.toString('utf8');
  });
  proc.stderr?.on('data', (b) => {
    stderr += b.toString('utf8');
  });

  const code: number = await new Promise((resolve) => {
    proc.on('exit', (c) => resolve(c ?? 1));
  });

  assert.strictEqual(code, 0, `Harness smoke exited ${code}\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`);

  // Ensure no secrets leaked to console
  assert.ok(!/\/dns-query/i.test(stdout + stderr), 'stdout/stderr must not contain upstream path');
  assert.ok(!/PERF_UPSTREAM_URL\s*=\s*https?:\/\/\S+\//i.test(stdout + stderr), 'must not print full upstream URL');

  const latest = path.join(outDir, tag, 'benchmark-latest.json');
  assert.ok(fs.existsSync(latest), `missing report ${latest}`);
  const report = JSON.parse(fs.readFileSync(latest, 'utf8'));
  assert.strictEqual(report.schema_version, 1);
  assert.strictEqual(report.harness.smoke, true);
  assert.strictEqual(report.config.upstream_hostname, null);
  assert.ok(Array.isArray(report.scenarios) && report.scenarios.length >= 2);

  const block = report.scenarios.find((s: any) => s.scenario === 'local_block');
  assert.ok(block, 'local_block scenario missing');
  assert.strictEqual(block.error_count, 0);
  assert.strictEqual(block.upstream_request_count, 0);
  assert.ok(block.token_lookup_count >= block.n - block.error_count);
  assert.ok(block.log_drain, 'log_drain missing');
  assert.ok(
    block.log_drain.actual >= block.log_drain.expected,
    `log drain actual ${block.log_drain.actual} < expected ${block.log_drain.expected}`
  );

  const plant = report.scenarios.find((s: any) => s.scenario === 'smoke_cache_plant');
  assert.ok(plant, 'smoke_cache_plant scenario missing');
  assert.ok(plant.cache_hit_count >= 1, 'planted cache hits not observed');

  const reportText = JSON.stringify(report);
  assert.ok(!/\/dns-query/i.test(reportText), 'report must not contain upstream path');
  assert.ok(!/"profile_id"\s*:/i.test(reportText), 'report must not contain profile_id field');

  // Cleanup harness temp report dir only
  fs.rmSync(outDir, { recursive: true, force: true });

  console.log('>>> [PERF HARNESS] Offline smoke PASSED');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
