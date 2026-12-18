import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { Http2SessionPool } from '../src/utils/http2Client';
async function main() {
 const pool = new Http2SessionPool(); let dials = 0;
 class Session extends EventEmitter {
  closed = false; destroyed = false;
  unref() {}
  close() { this.closed = true; }
 }
 (pool as any).getHttp2Module = async () => {
  await new Promise(r => setImmediate(r));
  return {connect: (_origin: string, options: any) => {assert.equal(typeof options.lookup,'function'); dials++;return new Session()}};
 };
 const sessions = await Promise.all(Array.from({length:64}, () => pool.getSession('https://example.com',false)));
 assert.equal(dials,1,'Concurrent cold requests must share one dial');
 assert.ok(sessions.every(s => s === sessions[0]));
 const old = sessions[0]; (old as any).closed = true;
 const replacement = await pool.getSession('https://example.com',false);
 assert.notEqual(old,replacement);
 old.emit('close'); old.emit('error',new Error('stale error'));
 assert.equal(await pool.getSession('https://example.com',false),replacement,'Stale events must not evict replacement');
 pool.closeAll();
 assert.ok(replacement.closed);
 const pending = pool.getSession('https://example.com',false);
 pool.closeAll();
 await assert.rejects(pending,/closed|cancel/i,'closeAll must cancel pending connection creation');
 console.log('HTTP/2 cold burst, stale eviction, and shutdown tests passed');
}
main().catch(e=>{console.error(e);process.exitCode=1});
