import assert from 'node:assert/strict';
import dns from 'node:dns';
import {syncBuiltinESMExports} from 'node:module';
import {safeNodeDnsLookup} from '../src/utils/validator';
import {fetchFromUpstream,resolveUpstreamEndpoint} from '../src/pipeline/resolver/transport';
import {http2SessionPool} from '../src/utils/http2Client';
import {http3SessionPool} from '../src/utils/http3Client';
async function main(){
 const original=dns.lookup;let calls=0;let records:any[]=[];
 const lookup=()=>new Promise((resolve,reject)=>safeNodeDnsLookup('rebind.example.com',{all:true},(e,a)=>e?reject(e):resolve(a)));
 try{
  (dns as any).lookup=(_h:any,_o:any,cb:any)=>{calls++;queueMicrotask(()=>cb(null,records))};syncBuiltinESMExports();
  for(const address of ['127.0.0.1','10.1.2.3','169.254.169.254','::1','::ffff:127.0.0.1','fc00::1']){
   records=[{address:'8.8.8.8',family:4},{address,family:address.includes(':')?6:4}];
   await assert.rejects(lookup(),/Blocked SSRF rebinding target/,'Every resolved address must be public');
  }
  records=[{address:'8.8.8.8',family:4}];assert.deepEqual(await lookup(),records);
  records=[{address:'127.0.0.1',family:4}];await assert.rejects(lookup(),/Blocked SSRF/);
  assert.equal(calls,8,'Every new resolution must revalidate; no stale positive IP cache');
  const before=calls;
  for(const target of ['https://127.0.0.1/dns-query','https://[::1]/dns-query','https://169.254.169.254/latest','https://user:password@dns.example/dns-query']){
   await assert.rejects(fetchFromUpstream(resolveUpstreamEndpoint(target),new Uint8Array(12)),/Blocked unsafe upstream URL/);
  }
  assert.equal(calls,before,'Static unsafe URLs must reject before network');
  await assert.rejects(fetchFromUpstream(resolveUpstreamEndpoint('http://8.8.8.8/dns-query'),new Uint8Array(12),undefined,true),/requires an encrypted/);
  records=[{address:'8.8.8.8',family:4},{address:'127.0.0.1',family:4}];
  await assert.rejects(http2SessionPool.request(new URL('https://rebind.example.com/dns-query'),new Uint8Array(12),1000),/Blocked SSRF rebinding target/);
  console.log('Mixed A/AAAA, mapped/private IP, fresh DNS rebinding, URL credentials, plaintext strict-PQC, and H2 connection guards passed');
 } finally {(dns as any).lookup=original;syncBuiltinESMExports();http2SessionPool.closeAll();http3SessionPool.closeAll()}
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
