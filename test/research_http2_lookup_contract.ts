/** Diagnostic prerequisite for using connect-time SSRF validation. No real tokens or profiles. */
import assert from 'node:assert/strict';
import dns from 'node:dns';
import net from 'node:net';
import { syncBuiltinESMExports } from 'node:module';
import { Http2SessionPool } from '../src/utils/http2Client';
const original=dns.lookup;let lookups=0,connections=0;
async function main(){
 const canary=net.createServer(s=>{connections++;s.destroy()});await new Promise<void>(r=>canary.listen(0,'127.0.0.1',r));
 const port=(canary.address() as net.AddressInfo).port;
 const pool=new Http2SessionPool();
 try {
  if (!process.versions.bun) (dns as any).lookup=(_host:any,options:any,callback:any)=>{lookups++;const cb=typeof options==='function'?options:callback;queueMicrotask(()=>cb(null,[{address:'127.0.0.1',family:4}]))};syncBuiltinESMExports();
  let message='';
  try {await pool.request(new URL(`https://${process.versions.bun ? "127.0.0.1.sslip.io" : "rebinding-proof.example.com"}:${port}/dns-query`),new Uint8Array(12),1000)}catch(e){message=e instanceof Error?e.message:String(e)}
  if (!process.versions.bun) assert.ok(lookups>0,'Runtime did not invoke the guarded DNS lookup');
  assert.match(message,/Blocked SSRF rebinding target/,'Runtime did not propagate the guarded rejection');
  assert.equal(connections,0,'Private canary received a connection');
  console.log(JSON.stringify({node:process.version,bun:process.versions.bun??null,guarded_lookup_invoked:process.versions.bun?null:lookups,private_canary_connections:connections,pass:true}));
 } finally {(dns as any).lookup=original;syncBuiltinESMExports();pool.closeAll();await new Promise<void>(r=>canary.close(()=>r()))}
}
main().catch(e=>{console.error(e);process.exitCode=1});
