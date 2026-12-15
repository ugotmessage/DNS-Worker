#!/usr/bin/env python3
"""Reproduce transport or live-AP SQL A/B in temporary source trees."""
import argparse
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import tarfile
import tempfile

root = pathlib.Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser()
parser.add_argument('--runtime', choices=['node', 'bun'], default='node')
parser.add_argument('--suite', choices=['transport', 'ap'], default='transport')
parser.add_argument('--out-dir', required=True)
parser.add_argument('--dry-run', action='store_true')
args = parser.parse_args()
if not args.dry_run and not os.environ.get('PERF_UPSTREAM_URL'):
    raise SystemExit('Set PERF_UPSTREAM_URL privately in the environment')
base = '6e6f9e2d98eb66f86fc25398d48632d82ff5156c'
out = pathlib.Path(args.out_dir).resolve()
out.mkdir(parents=True, exist_ok=True)
archive = subprocess.check_output(
    ['git', 'archive', '--format=tar', base, 'src', 'migrations', 'test/fixtures', 'package.json'], cwd=root
)
variants = [
    ('baseline', []), ('pool-only', ['pool']),
    ('validation-only', ['validation']), ('combined', ['pool', 'validation'])
]
if args.suite == 'ap':
    common = ['pool', 'validation', 'cache-correctness-v1']
    variants = [('reference', common), ('optimized', common + ['ap-identity'])]
manifest = {
    'base': base, 'runtime': args.runtime, 'suite': args.suite, 'variants': [],
    'constraints': 'Set externally; use identical CPU/memory/runtime/network for all variants.'
}
for name, patches in variants:
    with tempfile.TemporaryDirectory(prefix='dwp-ab-') as temp:
        lab = pathlib.Path(temp)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            for member in tar.getmembers():
                if member.name.startswith('/') or '..' in pathlib.PurePosixPath(member.name).parts:
                    raise RuntimeError('Unsafe archive member')
            tar.extractall(lab)
        (lab / 'node_modules').symlink_to(root / 'node_modules', target_is_directory=True)
        embedded = root / 'src/lib/turso/embeddedMigrations.ts'
        if embedded.exists():
            shutil.copyfile(embedded, lab / 'src/lib/turso/embeddedMigrations.ts')
        for patch in patches:
            subprocess.run(
                ['git', 'apply', str(root / f'docs/research/dns-performance/experiments/{patch}.patch')],
                cwd=lab, check=True
            )
        (lab / 'scripts').mkdir()
        shutil.copyfile(root / 'scripts/performance-transport-probe.ts', lab / 'scripts/performance-transport-probe.ts')
        files = ['src/utils/http2Client.ts', 'src/pipeline/resolver/transport.ts']
        env = os.environ.copy()
        env.update(PERF_VARIANT=name, PERF_COMMIT=base)
        cmd = [args.runtime] + (['--import', 'tsx'] if args.runtime == 'node' else [])
        if args.suite == 'transport':
            cmd += ['scripts/performance-transport-probe.ts', str(out / f'{name}-{args.runtime}.json')]
        else:
            shutil.copytree(root / 'scripts/research', lab / 'scripts/research', ignore=shutil.ignore_patterns('__pycache__'))
            env['PERF_LOCAL_ONLY'] = '1'
            env['PERF_GIT_COMMIT'] = base + '+' + ','.join(patches)
            cmd += ['scripts/research/run_harness.ts', '--out-dir', str(out), '--tag', name,
                    '--n', '1000', '--trials', '3', '--concurrency', '64', '--parallel']
            files += ['src/api/doh.ts', 'src/models/profile.ts', 'src/pipeline/cache.ts',
                      'src/pipeline/index.ts', 'src/pipeline/resolver/observability.ts',
                      'src/utils/dns/cacheTtl.ts', 'src/pipeline/resolver/index.ts', 'src/utils/geoip.ts']
        hashes = {file: hashlib.sha256((lab / file).read_bytes()).hexdigest() for file in files}
        if not args.dry_run:
            subprocess.run(cmd, cwd=lab, env=env, check=True)
        manifest['variants'].append({'variant': name, 'patches': patches, 'source_sha256': hashes})
(out / f'manifest-{args.suite}-{args.runtime}.json').write_text(json.dumps(manifest, indent=2) + '\n')
