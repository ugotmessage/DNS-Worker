import assert from 'node:assert/strict';
import { createSyntheticFixture, cleanupSyntheticFixture } from '../scripts/research/synthetic_db';
import { initNodeGlobals } from '../src/serverfull/cache';
import { handleDoHRequest } from '../src/api/doh';
import { buildDNSQuery, buildResponseMulti, parseDNSAnswer } from '../src/utils/dns';
import { buildDnsQueryVariantKey, computeDnsCacheKey, setCachedDnsEntry, dnsCache, clearLocalProfileCache } from '../src/pipeline/cache';
import { invalidateProfileLogKeyCache } from '../src/pipeline/logBatcher';
import { flushLogBatch } from '../src/pipeline/logBatcher';
async function main() {
 initNodeGlobals(); const f=await createSyntheticFixture();
 const originalFetch=globalThis.fetch;let outbound=0;
 globalThis.fetch=(async()=>{outbound++;throw new Error('Unexpected outbound request in offline security test')}) as any;
 const env:any={DB:f.db,DATABASE_SERVICE:'File',SERVERFULL_DB_PATH:f.dbPath,JWT_SECRET:'synthetic',DNS_CACHE_SIZE:'20000'};
 const ctx:any={waitUntil:(p:Promise<any>)=>{p.catch(()=>{})},passThroughOnException(){}};
 const domain='cached.example.com';
 const makeReq=()=>new Request('https://doh.dns.local/'+f.accessToken,{method:'POST',headers:{'content-type':'application/dns-message','CF-Connecting-IP':'127.0.0.1'},body:buildDNSQuery(domain,'A') as any});
 const seedQuery=buildDNSQuery(domain,'A');const key=await computeDnsCacheKey(f.profileId,domain,'A',buildDnsQueryVariantKey(makeReq(),seedQuery));
 const answer=buildResponseMulti(seedQuery,[{type:'A',value:'203.0.113.10',ttl:60},{name:'alias.example.com',type:'CNAME',value:domain,ttl:600}]);
 setCachedDnsEntry(key,{profileId:f.profileId,answer,ttl:60,action:'PASS',expiresAt:Date.now()+60000,cachedAt:Date.now()-2100} as any);
 const request=async(token=f.accessToken,db:any=f.db)=>handleDoHRequest(makeReq(),{...env,DB:db},ctx,token,true);
 try {
  for(let i=0;i<3;i++){const r=await request();assert.equal(r.status,200);const bytes=new Uint8Array(await r.arrayBuffer());assert.ok(parseDNSAnswer(bytes)[0].ttl<=58,'Wire TTL must age');assert.ok(parseDNSAnswer(bytes)[1].ttl>500,'Longer RR retains its own TTL beyond memory expiry');}
  await new Promise(r=>setTimeout(r,80));await flushLogBatch(env);
  assert.equal((await f.db.prepare('SELECT COUNT(*) AS c FROM logs').first<any>())?.c,3,'All cache hits must persist a query log');
  assert.equal((await request('x'.repeat(26))).status,404);
  await f.db.prepare('UPDATE access_points SET profile_id = NULL WHERE id = ?').bind(f.accessPointId).run();
  assert.equal((await request()).status,404,'Unbound AP rejected even with warm cache');
  await f.db.prepare('UPDATE access_points SET profile_id = ?, token = ? WHERE id = ?').bind(f.profileId,'z'.repeat(26),f.accessPointId).run();
  assert.equal((await request()).status,404,'Revoked token rejected immediately');
  await f.db.prepare('UPDATE access_points SET token = ? WHERE id = ?').bind(f.accessToken,f.accessPointId).run();
  assert.equal((await request()).status,200);
  assert.equal((await request(f.accessToken,{prepare(){throw new Error('synthetic DB failure')}})).status,503,'Auth DB failure fails closed');
  const alt='altperf';const now=Math.floor(Date.now()/1000);
  await f.db.prepare('INSERT INTO profiles (id,name,settings,owner_id,profile_key,created_at,updated_at) VALUES (?,?,?,?,?,?,?)').bind(alt,'Synthetic alternate',JSON.stringify({upstream:['https://dns.example/dns-query'],default_policy:'BLOCK',log_retention_days:7,block_mode:'NULL_IP',ecs:{enabled:false}}),f.userId,'f'.repeat(26),now,now).run();
  assert.equal((await request('f'.repeat(26))).status,404,'Strong profile key must never substitute for a bound AP');
  await f.db.prepare('UPDATE access_points SET profile_id = ? WHERE id = ?').bind(alt,f.accessPointId).run();
  const rebound=await request();assert.equal(rebound.status,200);
  assert.equal(parseDNSAnswer(new Uint8Array(await rebound.arrayBuffer()))[0].data,'0.0.0.0','AP rebinding must apply the new profile policy despite an old warm cache');
  await f.db.prepare('UPDATE access_points SET profile_id = ? WHERE id = ?').bind(f.profileId,f.accessPointId).run();
  const restored=await request();assert.equal(restored.status,200);assert.equal(parseDNSAnswer(new Uint8Array(await restored.arrayBuffer()))[0].data,'203.0.113.10');

  const other=await computeDnsCacheKey('other-profile',domain,'A',buildDnsQueryVariantKey(makeReq(),seedQuery));assert.notEqual(other,key);
  const cd=seedQuery.slice();cd[3]|=0x10;assert.notEqual(await computeDnsCacheKey(f.profileId,domain,'A',buildDnsQueryVariantKey(makeReq(),cd)),key);
  const edns=new Uint8Array(seedQuery.length+11);edns.set(seedQuery);edns[11]=1;
  edns.set([0,0,41,4,208,0,0,0,0,0,0],seedQuery.length);
  const ednsDo=edns.slice();ednsDo[seedQuery.length+7]=0x80;
  assert.notEqual(await computeDnsCacheKey(f.profileId,domain,'A',buildDnsQueryVariantKey(makeReq(),edns)),await computeDnsCacheKey(f.profileId,domain,'A',buildDnsQueryVariantKey(makeReq(),ednsDo)),'DO variants must never share an answer');
  const foreignReq=new Request('https://doh.dns.local/',{headers:{'CF-Connecting-IP':'192.0.3.1'}});
  assert.notEqual(await computeDnsCacheKey(f.profileId,domain,'A',buildDnsQueryVariantKey(foreignReq,seedQuery)),key,'Client ECS buckets remain isolated');
  const settings=JSON.parse((await f.db.prepare('SELECT settings FROM profiles WHERE id = ?').bind(f.profileId).first<any>()).settings);
  settings.log_retention_days=0;await f.db.prepare('UPDATE profiles SET settings=? WHERE id=?').bind(JSON.stringify(settings),f.profileId).run();await clearLocalProfileCache(f.profileId);assert.equal(dnsCache.has(key),false,'Policy change invalidates cache');
  assert.equal(outbound,0,'Invalid tokens never cause fail-open network fetch');
  console.log('Cache logs/TTL, fresh token/unbound/revoked/DB-failure, profile/CD/DO/ECS isolation, AP rebinding, and policy invalidation passed');
 }finally {globalThis.fetch=originalFetch;dnsCache.clear();invalidateProfileLogKeyCache(f.profileId);cleanupSyntheticFixture(f)}
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
