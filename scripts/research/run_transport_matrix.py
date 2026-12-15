#!/usr/bin/env python3
"""Reproduce transport A/B in throwaway source trees. Never edits the checkout."""
import argparse,io,json,os,pathlib,shutil,subprocess,tarfile,tempfile,hashlib
root=pathlib.Path(__file__).resolve().parents[2]
parser=argparse.ArgumentParser();parser.add_argument('--runtime',choices=['node','bun'],default='node');parser.add_argument('--out-dir',required=True);parser.add_argument('--dry-run',action='store_true');args=parser.parse_args()
if not args.dry_run and not os.environ.get('PERF_UPSTREAM_URL'):raise SystemExit('Set PERF_UPSTREAM_URL privately in the environment')
base='6e6f9e2d98eb66f86fc25398d48632d82ff5156c'
out=pathlib.Path(args.out_dir).resolve();out.mkdir(parents=True,exist_ok=True)
archive=subprocess.check_output(['git','archive','--format=tar',base,'src','migrations','test/fixtures','package.json'],cwd=root)
manifest={'base':base,'runtime':args.runtime,'variants':[],'constraints':'Set externally; use identical CPU/memory/runtime/network for all variants.'}
for name,patches in [('baseline',[]),('pool-only',['pool']),('validation-only',['validation']),('combined',['pool','validation'])]:
 with tempfile.TemporaryDirectory(prefix='dwp-transport-') as temp:
  lab=pathlib.Path(temp)
  with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
   for member in tar.getmembers():
    if member.name.startswith('/') or '..' in pathlib.PurePosixPath(member.name).parts:raise RuntimeError('Unsafe archive member')
   tar.extractall(lab)
  (lab/'node_modules').symlink_to(root/'node_modules',target_is_directory=True)
  embedded=root/'src/lib/turso/embeddedMigrations.ts'
  if embedded.exists():shutil.copyfile(embedded,lab/'src/lib/turso/embeddedMigrations.ts')
  for patch in patches:
   subprocess.run(['git','apply',str(root/f'docs/research/dns-performance/experiments/{patch}.patch')],cwd=lab,check=True)
  (lab/'scripts').mkdir();shutil.copyfile(root/'scripts/performance-transport-probe.ts',lab/'scripts/performance-transport-probe.ts')
  files=['src/utils/http2Client.ts','src/pipeline/resolver/transport.ts']
  hashes={f:hashlib.sha256((lab/f).read_bytes()).hexdigest() for f in files}
  env=os.environ.copy();env['PERF_VARIANT']=name;env['PERF_COMMIT']=base
  cmd=[args.runtime]+(['--import','tsx'] if args.runtime=='node' else [])+['scripts/performance-transport-probe.ts',str(out/f'{name}-{args.runtime}.json')]
  if not args.dry_run: subprocess.run(cmd,cwd=lab,env=env,check=True)
  manifest['variants'].append({'variant':name,'patches':patches,'source_sha256':hashes})
(out/f'manifest-{args.runtime}.json').write_text(json.dumps(manifest,indent=2)+'\n')
