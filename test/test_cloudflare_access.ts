import assert from 'node:assert/strict';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { createAccessVerifier, getAccessConfig } from '../src/lib/cloudflareAccess';
import worker from '../src/app';
async function main() {
  const env: any = { PUBLIC_DOH_ORIGIN: 'https://dns.example.com', ADMIN_WEB_ORIGIN: 'https://admin.example.com', CF_ACCESS_TEAM_DOMAIN: 'fixture.cloudflareaccess.com', CF_ACCESS_AUD: 'a'.repeat(64) };
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const jwk = { ...await exportJWK(publicKey), kid: 'fixture-key', alg: 'RS256', use: 'sig' };
  let fetches = 0;
  const verify = createAccessVerifier((async (url, init) => {
    fetches++; assert.equal(String(url), 'https://fixture.cloudflareaccess.com/cdn-cgi/access/certs'); assert.equal(init?.redirect, 'manual');
    return Response.json({ keys: [jwk] });
  }) as typeof fetch);
  const now = Math.floor(Date.now()/1000);
  const sign = (claims: Record<string, unknown> = {}, header: any = {}) => new SignJWT({iss:'https://fixture.cloudflareaccess.com',aud:env.CF_ACCESS_AUD,iat:now,exp:now+300,...claims}).setProtectedHeader({alg:'RS256',kid:'fixture-key',...header}).sign(privateKey);
  const req = (token?: string) => new Request('https://admin.example.com/api/auth/config', {headers: token ? {'Cf-Access-Jwt-Assertion':token} : { 'CF-Access-Authenticated-User-Email':'forged@example.com','CF-Connecting-IP':'1.1.1.1' }});
  assert.equal(await verify(req(),env),null);assert.equal(fetches,0);
  const valid = await sign(); assert.ok(await verify(req(valid),env)); assert.ok(await verify(req(valid),env)); assert.equal(fetches,1,'JWKS reused; JWT signature verified every request');
  for (const claims of [{iss:'https://attacker.example'},{aud:'b'.repeat(64)},{exp:now-1},{nbf:now+100},{iat:now+100},{iat:now-90000,exp:now+10}]) assert.equal(await verify(req(await sign(claims)),env),null);
  const bits=valid.split('.'); bits[1]=Buffer.from(JSON.stringify({iss:'https://fixture.cloudflareaccess.com',aud:env.CF_ACCESS_AUD,iat:now,exp:now+1000000})).toString('base64url');
  assert.equal(await verify(req(bits.join('.')),env),null,'Tampering rejected');
  assert.equal(await verify(req('a'.repeat(20000)),env),null);
  assert.throws(()=>getAccessConfig({...env,CF_ACCESS_TEAM_DOMAIN:'127.0.0.1'}));assert.throws(()=>getAccessConfig({...env,CF_ACCESS_AUD:''}));
  const unavailable=createAccessVerifier((async()=>{throw new Error('fixture outage')}) as typeof fetch);
  assert.equal(await unavailable(req(valid),env),null);
  const redirected=createAccessVerifier((async()=>new Response('',{status:302,headers:{location:'http://127.0.0.1'}})) as typeof fetch);
  assert.equal(await redirected(req(valid),env),null);
  const oversized=createAccessVerifier((async()=>new Response('x'.repeat(70000))) as typeof fetch);
  assert.equal(await oversized(req(valid),env),null);
  const ctx:any={waitUntil(p:Promise<any>){p.catch(()=>{})}};
  for(const path of ['/','/api/auth/config','/assets/app.js','/api/admin/runtime','/api/ws']) assert.equal((await worker.fetch(new Request('https://admin.example.com'+path,{headers:{'CF-Access-Authenticated-User-Email':'forged@example.com'}}),env,ctx)).status,403);
  assert.equal((await worker.fetch(new Request('https://admin.example.com/'),{} as any,ctx)).status,503,'Missing origins never enter legacy admin');
  assert.equal((await worker.fetch(new Request('https://dns.example.com/api/auth/config'),env,ctx)).status,404);
  console.log('Access RS256 signature/issuer/audience/time, key reuse, outage/redirect/size, header spoofing and origin bypass tests passed');
}
main().catch(e=>{console.error(e);process.exitCode=1});
