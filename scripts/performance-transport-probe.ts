/** Isolated transport diagnostics. Endpoint path is read from env and never emitted. */
import fs from 'node:fs';
import path from 'node:path';
import http2 from 'node:http2';
import { performance, PerformanceObserver } from 'node:perf_hooks';
import { buildDNSQuery } from '../src/utils/dns';
import { http3SessionPool } from '../src/utils/http3Client';
import { http2SessionPool } from '../src/utils/http2Client';
import { fetchFromUpstream, resolveUpstreamEndpoint } from '../src/pipeline/resolver/transport';
import { isSafeUrlWithDnsCheck } from '../src/utils/validator';
const endpoint=process.env.PERF_UPSTREAM_URL;
if(!endpoint)throw new Error('PERF_UPSTREAM_URL required');
const out=process.argv[2];if(!out)throw new Error('output JSON path required');
function summary(a:number[]){const s=[...a].sort((a,b)=>a-b);const q=(p:number)=>s[Math.min(s.length-1,Math.ceil(s.length*p)-1)]??null;return{n:s.length,mean_ms:s.reduce((a,b)=>a+b,0)/Math.max(1,s.length),p50_ms:q(.5),p95_ms:q(.95),p99_ms:q(.99)}}
const pool:any=http2SessionPool;let created=0;const all=new Set<http2.ClientHttp2Session>();
const getter=pool.getHttp2Module.bind(pool);
pool.getHttp2Module=async()=>{const m=await getter();return{...m,connect:(...args:any[])=>{created++;const s=m.connect(...args);all.add(s);return s;}}};
let dnsTimes:number[]=[];
const observer=new PerformanceObserver(items=>{for(const e of items.getEntries())dnsTimes.push(e.duration)});observer.observe({entryTypes:['dns']});
function close(){http3SessionPool.closeAll();pool.closeAll();for(const s of all)s.destroy();all.clear()}
async function main(){
 const validation:number[]=[];
 for(let i=0;i<50;i++){const t=performance.now();if(!await isSafeUrlWithDnsCheck(endpoint!))throw new Error('endpoint validation failed');validation.push(performance.now()-t)}
 const phases:any[]=[];
 for(const mode of ['guarded_pool','forward_transport'])for(const concurrency of [1,16,64]){
  close();await new Promise(r=>setTimeout(r,30));created=0;dnsTimes=[];
  const times:number[]=[];const reported:number[]=[];let errors=0;let next=0;
  const cpu=process.cpuUsage();const start=performance.now();
  await Promise.all(Array.from({length:concurrency},async()=>{while(true){const i=next++;if(i>=128)break;const query=buildDNSQuery('example.com','A');query[0]=i>>8;query[1]=i&255;const t=performance.now();try{
   const result=mode==='guarded_pool'?await pool.request(new URL(endpoint!),query):await fetchFromUpstream(resolveUpstreamEndpoint(endpoint!),query);
   const answer=result.answer;if(answer.length<12||answer[0]!==query[0]||answer[1]!==query[1]||(answer[3]&15)!==0)throw new Error('DNS validation failure');
   if('latency'in result)reported.push(result.latency);
  }catch{errors++}times.push(performance.now()-t)}}));
  const wall=performance.now()-start;const usage=process.cpuUsage(cpu);await new Promise(r=>setTimeout(r,20));
  phases.push({mode,concurrency,...summary(times),wall_ms:wall,qps:128/(wall/1000),errors,error_rate:errors/128,sessions_created:created,dns:summary(dnsTimes),reported_transport:summary(reported),cpu_pct_one_core:(usage.user+usage.system)/1000/wall*100,rss_bytes:process.memoryUsage().rss});
 }
 close();observer.disconnect();
 const report={schema:1,variant:process.env.PERF_VARIANT??null,dns_observer_available:!process.versions.bun, runtime_bun:process.versions.bun??null,commit:process.env.PERF_COMMIT??'unspecified',node:process.version,platform:process.platform,architecture:process.arch,upstream_host:new URL(endpoint!).hostname,validation:summary(validation),phases};
 fs.mkdirSync(path.dirname(out),{recursive:true});fs.writeFileSync(out,JSON.stringify(report,null,2));console.log(JSON.stringify({validation:report.validation,phases:phases.map(p=>({mode:p.mode,c:p.concurrency,p50:p.p50_ms,p95:p.p95_ms,sessions:p.sessions_created,errors:p.errors,dns:p.dns.n}))}));
}
main().then(()=>process.exit(0)).catch(()=>{close();observer.disconnect();console.error('Transport probe failed (details withheld to avoid endpoint disclosure)');process.exitCode=1});
