import assert from 'node:assert/strict';
import { initNodeGlobals } from '../src/serverfull/cache';
import { createSyntheticFixture, cleanupSyntheticFixture } from '../scripts/research/synthetic_db';
import { buildDNSQuery, buildResponse, parseDNSAnswer } from '../src/utils/dns';
import { recordSuccessAndCache } from '../src/pipeline/resolver/observability';
import { dnsCache, computeDnsCacheKey, buildDnsQueryVariantKey, clearLocalProfileCache } from '../src/pipeline/cache';
import { flushLogBatch, invalidateProfileLogKeyCache } from '../src/pipeline/logBatcher';
async function main(){
 initNodeGlobals();const f=await createSyntheticFixture();const original=fetch;
 let release!:()=>void;const gate=new Promise<void>(r=>release=r);let providerCalls=0;
 globalThis.fetch=(async()=>{providerCalls++;await gate;return Response.json({success:true,country:'Synthetic',country_code:'ZZ'})}) as any;
 const tasks:Promise<any>[]=[];const ctx:any={waitUntil:(p:Promise<any>)=>{tasks.push(p);p.catch(()=>{})}};
 const context:any={env:{DB:f.db,DATABASE_SERVICE:'File'},ctx,profileId:f.profileId,accessPointId:f.accessPointId,startTime:Date.now()};
 const settings:any={upstream:['https://dns.example/dns-query'],log_retention_days:7,skip_log_on_pass:false};
 const request=new Request('https://doh.dns.local/',{headers:{'CF-Connecting-IP':'127.0.0.1'}});
 try{
  const raw=buildDNSQuery('publication.example.com','A');raw[3]|=0x10;const query={name:'publication.example.com',type:'A',raw};
  const key=await computeDnsCacheKey(f.profileId,query.name,query.type,buildDnsQueryVariantKey(request,raw));
  const answer=buildResponse(raw,'A','8.8.8.8',60,0);
  recordSuccessAndCache(request,query,context,settings,'PASS',undefined,parseDNSAnswer(answer),answer,60,settings.upstream[0]);
  raw.fill(0); // Handler cleanup must not change the pending publication key.
  await new Promise(r=>setTimeout(r,40));
  assert.equal(providerCalls,1);assert.ok(dnsCache.has(key),'Cache publication must not wait for GeoIP');
  release();await tasks[0];await new Promise(r=>setTimeout(r,20));await flushLogBatch(context.env);
  assert.equal((await f.db.prepare('SELECT COUNT(*) AS c FROM logs').first<any>())?.c,1);
  await clearLocalProfileCache(f.profileId);invalidateProfileLogKeyCache(f.profileId);
  const raw2=buildDNSQuery('race.example.com','A');const q2={name:'race.example.com',type:'A',raw:raw2};const a2=buildResponse(raw2,'A','203.0.113.10',60,0);
  recordSuccessAndCache(request,q2,context,settings,'PASS',undefined,parseDNSAnswer(a2),a2,60,settings.upstream[0]);
  await clearLocalProfileCache(f.profileId);await new Promise(r=>setTimeout(r,30));
  assert.equal(dnsCache.size,0,'In-flight publication must not resurrect invalidated policy');
  console.log('Cache publication before GeoIP, captured query variant, durable logging, and invalidation race passed');
 }finally {release();globalThis.fetch=original;await flushLogBatch(context.env);dnsCache.clear();invalidateProfileLogKeyCache(f.profileId);cleanupSyntheticFixture(f)}
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
