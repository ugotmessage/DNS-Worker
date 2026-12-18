#!/usr/bin/env python3
"""Bounded regression runner (some existing transport tests use public DNS); emits sanitized pass/fail metadata, not fixture logs."""
import json, pathlib, subprocess, time, sys
root=pathlib.Path(__file__).resolve().parents[2]
cases=['test_sql_trigger_split','test_legacy_bound_ap_tokens','test_ssrf_pool_guard','test_dns_cache_ttl','test_http2_pool_concurrency','test_geoip_singleflight','test_cache_publication','test_performance_security','test_hybrid_routing','test_performance_harness','test_memory_lifecycle','test_adguard_hybrid_pipeline','test_log_protocol_and_dest_flag','test_log_budget_and_rollup','test_log_retention_options','test_security_audit_round3','test_http3_transport','test_cache_purge']
results=[]
for name in cases:
 start=time.monotonic()
 try:
  p=subprocess.run(['node','--import','tsx',f'test/{name}.ts'],cwd=root,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=90)
  result={'test':name,'passed':p.returncode==0,'exit_code':p.returncode,'elapsed_seconds':round(time.monotonic()-start,3)}
 except subprocess.TimeoutExpired:
  result={'test':name,'passed':False,'reason':'timeout_90s','elapsed_seconds':90}
 results.append(result);print(json.dumps(result),flush=True)
output=pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else root/'tmp/regressions.json'
output.parent.mkdir(parents=True,exist_ok=True);output.write_text(json.dumps({'runtime':subprocess.check_output(['node','--version'],text=True).strip(),'tests':results},indent=2)+'\n')
sys.exit(0 if all(r['passed'] for r in results) else 1)
