import assert from 'node:assert/strict';
import { fetchGeoIP } from '../src/utils/geoip';
async function main() {
 const original = globalThis.fetch; let calls=0;
 try {
  globalThis.fetch = (async () => {calls++; await new Promise(r=>setTimeout(r,15)); return Response.json({success:true,country:'Synthetic',country_code:'ZZ',connection:{isp:'Fixture'}});}) as any;
  const results = await Promise.all(Array.from({length:100},()=>fetchGeoIP('8.8.4.4')));
  console.log(JSON.stringify({concurrent_requests:100,provider_calls:calls,complete:results.every(r=>r?.country_code==='ZZ')}));
  assert.equal(calls,1,'Concurrent GeoIP enrichment must share the same fetch');
  assert.ok(results.every(r=>r?.country_code==='ZZ'));
  await fetchGeoIP('8.8.4.4'); assert.equal(calls,1,'Successful result stays cached');
  assert.equal(await fetchGeoIP('127.0.0.1'),null);assert.equal(calls,1,'Private addresses must not be fetched');
  calls=0;globalThis.fetch=(async()=>{calls++;return new Response('',{status:503})}) as any;
  assert.equal(await fetchGeoIP('9.9.9.10'),null);assert.equal(calls,2,'Both providers tried');
  assert.equal(await fetchGeoIP('9.9.9.10'),null);assert.equal(calls,4,'Do not hide later metadata recovery with negative caching');
  console.log('GeoIP single-flight, cache, private-IP, and failure retry tests passed');
 } finally {globalThis.fetch=original}
}
main().catch(e=>{console.error(e);process.exitCode=1});
