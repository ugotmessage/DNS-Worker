/** Low-rate, read-only network observations; never load-test a live deployment. */
import fs from 'node:fs';
import path from 'node:path';
import http2 from 'node:http2';
import { performance } from 'node:perf_hooks';
import { buildDNSQuery } from '../src/utils/dns';
async function main(){
 const upstream=process.env.PERF_UPSTREAM_URL!,origin=process.env.PERF_LIVE_ORIGIN!,token=process.env.PERF_LIVE_TOKEN!,lan=process.env.PERF_LIVE_LAN!;
 if(!upstream||!origin||!token||!lan)throw new Error('Private environment configuration required');
 const out=process.argv[2];const phases:any[]=[];
 const summarise=(a:number[])=>{a.sort((a,b)=>a-b);return{n:a.length,mean_ms:a.reduce((a,b)=>a+b,0)/a.length,p50_ms:a[Math.ceil(a.length*.5)-1],p95_ms:a[Math.ceil(a.length*.95)-1],p99_ms:a[Math.ceil(a.length*.99)-1]}};
 for(const label of ['direct_nextdns','live_worker_lan','live_worker_public_hairpin']){
  const target=new URL(label==='direct_nextdns'?upstream:origin);const p=label==='direct_nextdns'?target.pathname+target.search:'/'+token;
  const session=http2.connect(target.origin,{rejectUnauthorized:true,servername:target.hostname,...(label==='live_worker_lan'?{lookup:(_h:any,o:any,cb:any)=>o?.all?cb(null,[{address:lan,family:4}]):cb(null,lan,4)}:{})});session.on('error',()=>{});
  const a:number[]=[];let errors=0;let first:number|null=null;
  for(let i=0;i<21;i++){
   const q=buildDNSQuery('example.com','A');q[0]=0x53;q[1]=i;
   const t=performance.now();
   try{await new Promise<void>((resolve,reject)=>{const req=session.request({':method':'POST',':path':p,'content-type':'application/dns-message',accept:'application/dns-message'});const b:Buffer[]=[];let status=0;req.setTimeout(10000,()=>req.destroy(new Error('timeout')));req.on('response',h=>status=Number(h[':status']));req.on('data',c=>b.push(Buffer.isBuffer(c)?c:Buffer.from(c)));req.on('error',reject);req.on('end',()=>{const r=Buffer.concat(b);if(status!==200||r.length<12||r[0]!==q[0]||r[1]!==q[1]||![0,3].includes(r[3]&15))reject(new Error('response invalid'));else resolve()});req.end(q)})}catch{errors++}
   const elapsed=performance.now()-t;if(i===0)first=elapsed;else a.push(elapsed);
   await new Promise(r=>setTimeout(r,100));
  }
  session.destroy();phases.push({label,first_connection_ms:first,...summarise(a),errors,concurrency:1,synthetic_question:'example.com A',production_version_controlled:false});
 }
 const report={created_at:new Date().toISOString(),node:process.version,production_policy:'No service/configuration/DB edits. Only 42 ordinary synthetic DNS queries; no concurrent load.',scope:'Observational network paths only; not an optimized/baseline production A/B.',phases};
 fs.mkdirSync(path.dirname(out),{recursive:true});fs.writeFileSync(out,JSON.stringify(report,null,2));console.log(JSON.stringify(report));
}
main().catch(()=>{console.error('Network observation failed; endpoint details withheld');process.exitCode=1});
