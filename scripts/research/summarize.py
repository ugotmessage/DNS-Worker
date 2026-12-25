#!/usr/bin/env python3
"""Pool raw latency samples, retain per-trial QPS/CPU semantics, produce an audit CSV."""
import csv,json,pathlib,sys,statistics,collections
files=[pathlib.Path(p) for p in sys.argv[1:]]
writer=csv.writer(sys.stdout)
writer.writerow(['file','scenario','concurrency','transport','requests','mean_ms','p50_ms','p95_ms','p99_ms','qps','error_rate','cache_hit_rate','cpu_one_core_pct_mean','rss_peak_mib','persisted_logs','expected_logs'])
def percentile(a,p):
 a=sorted(a);idx=(len(a)-1)*p;lo=int(idx);hi=min(lo+1,len(a)-1);return a[lo]+(a[hi]-a[lo])*(idx-lo)
for file in files:
 report=json.loads(file.read_text());groups=collections.defaultdict(list)
 for s in report['scenarios']:groups[(s['scenario'],s['concurrency'],s.get('transport'))].append(s)
 for (scenario,c,transport),rows in groups.items():
  samples=[v for r in rows for v in r['samples_ms']];n=sum(r['n'] for r in rows);logs=[r['log_drain'] for r in rows if r['log_drain']]
  server=scenario!='direct_upstream'
  cpu=statistics.mean((r['server_resources']['cpu_user_pct'] or 0)+(r['server_resources']['cpu_system_pct'] or 0) for r in rows) if server else ''
  rss=max(r['server_resources']['rss_peak_bytes'] for r in rows)/1024**2 if server else ''
  nums=[statistics.mean(samples),percentile(samples,.5),percentile(samples,.95),percentile(samples,.99),n/sum(r['wall_ms'] for r in rows)*1000,sum(r['error_count'] for r in rows)/n,sum(r['cache_hit_count'] for r in rows)/n,cpu,rss]
  writer.writerow([file.name,scenario,c,transport,n,*[round(v,4) if isinstance(v,(float,int)) else v for v in nums],sum(r['actual'] for r in logs) if logs else '',sum(r['expected'] for r in logs) if logs else ''])
