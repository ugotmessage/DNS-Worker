import assert from 'node:assert/strict';
import http from 'node:http';
import worker from '../src/app';
import { createHttpRequestHandler } from '../src/serverfull/http/handler';

async function main() {
  const original = worker.fetch;
  const cases = [
    {status:403,type:null,body:'Access denied',expected:'text/plain; charset=utf-8'},
    {status:500,type:null,body:'Internal error',expected:'text/plain; charset=utf-8'},
    {status:403,type:'application/json',body:'{"error":"denied"}',expected:'application/json'},
    {status:200,type:'text/html; charset=utf-8',body:'<html>fixture</html>',expected:'text/html; charset=utf-8'},
    {status:200,type:'application/dns-message',body:new Uint8Array([1,2,3,4]),expected:'application/dns-message'},
    {status:204,type:null,body:null,expected:undefined},
  ];
  let current = cases[0];
  worker.fetch = async () => {
    const r = new Response(current.body,{status:current.status});
    r.headers.delete('Content-Type'); // Reproduces the untyped Bun error on Node too.
    if (current.type) r.headers.set('Content-Type',current.type);
    return r;
  };
  const server=http.createServer(createHttpRequestHandler({} as any,'http','127.0.0.1',0));
  try {
    await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',resolve));
    const port=(server.address() as {port:number}).port;
    for (const fixture of cases) {
      current=fixture;
      const r=await new Promise<{status:number,type:string|undefined,body:Buffer}>((resolve,reject)=>{
        const req=http.get({hostname:'127.0.0.1',port,path:'/'},res=>{
          const chunks:Buffer[]=[];res.on('data',c=>chunks.push(c));
          res.on('end',()=>resolve({status:res.statusCode!,type:res.headers['content-type'],body:Buffer.concat(chunks)}));
        });req.on('error',reject);req.setTimeout(5000,()=>req.destroy(new Error('timeout')));
      });
      assert.equal(r.status,fixture.status);assert.equal(r.type,fixture.expected);
      assert.deepEqual(r.body,fixture.body===null?Buffer.alloc(0):Buffer.from(fixture.body));
    }
    console.log('PASS untyped error MIME fallback; denial/status/body and explicit HTML/JSON/DoH MIME preserved');
  } finally {worker.fetch=original;await new Promise<void>(resolve=>server.close(()=>resolve()));}
}
main().catch(e=>{console.error(e);process.exitCode=1});
