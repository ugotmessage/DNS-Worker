#!/usr/bin/env python3
"""Publication-ready SVG from the committed raw benchmark samples (no network)."""
import argparse,json,pathlib,statistics
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
parser=argparse.ArgumentParser();parser.add_argument('--results',required=True);parser.add_argument('--out',required=True);args=parser.parse_args()
root=pathlib.Path(args.results)
def rows(file,scenario,c):return [r for r in json.loads((root/file).read_text())['scenarios']if r['scenario']==scenario and r['concurrency']==c and r['transport']=='reused_connection']
def quantile(file,scenario,c,p):
 a=sorted(v for r in rows(file,scenario,c)for v in r['samples_ms']);idx=(len(a)-1)*p;lo=int(idx);hi=min(lo+1,len(a)-1);return a[lo]+(a[hi]-a[lo])*(idx-lo)
def qps(file,scenario):
 a=rows(file,scenario,64);return sum(r['n']for r in a)/sum(r['wall_ms']for r in a)*1000
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'svg.fonttype':'none'})
fig,axes=plt.subplots(1,2,figsize=(11,4.6),layout='constrained')
labels=['NextDNS\nreused H2','Worker miss\nbaseline','Worker miss\nfinal','Worker hit\nfinal']
series=[('final-positive-bun.json','direct_upstream'),('positive-baseline-bun.json','worker_cold_cache'),('final-positive-bun.json','worker_cold_cache'),('final-bun.json','worker_hot_cache')]
values=[quantile(f,s,1,.5)for f,s in series];bars=axes[0].bar(labels,values,color=['#64748b','#f59e0b','#0891b2','#0d9488'])
axes[0].bar_label(bars,fmt='%.2f ms',padding=3);axes[0].set_ylabel('P50 latency (ms)');axes[0].set_title('Single-query positive DNS workload');axes[0].set_ylim(0,max(values)*1.24)
x=[0,1];before=[qps('auth-reference-bun.json',s)for s in ['worker_hot_cache','local_block']];after=[qps('auth-optimized-bun.json',s)for s in ['worker_hot_cache','local_block']]
a=axes[1].bar([i-.18 for i in x],before,.36,label='General AP lookup',color='#64748b');b=axes[1].bar([i+.18 for i in x],after,.36,label='Dedicated live AP lookup',color='#0891b2');axes[1].bar_label(a,fmt='%.0f',padding=3);axes[1].bar_label(b,fmt='%.0f',padding=3)
axes[1].set_xticks(x,['Cache hit','Local block']);axes[1].set_ylabel('Queries / second');axes[1].set_title('C64 sustained, same features, 2 CPU quota');axes[1].legend(loc='lower right',fontsize=8);axes[1].set_ylim(0,max(after)*1.2)
for ax in axes:ax.spines[['top','right']].set_visible(False);ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True)
fig.suptitle('DNS-Worker research: verified authorization and complete query logs',fontsize=12)
fig.savefig(args.out,format=pathlib.Path(args.out).suffix.lstrip('.') or 'svg',metadata={'Date':None} if args.out.endswith('.svg') else None);plt.close(fig)
