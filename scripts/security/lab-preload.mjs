/** TEST ONLY. Explicit Bun --preload mounted by isolated-lab override, never shipped in runtime. */
import fs from 'node:fs';
const keys=JSON.parse(fs.readFileSync('/lab/jwks.json','utf8'));
const nativeFetch=globalThis.fetch;
globalThis.fetch=(input,init)=>{
  const url=typeof input==='string'?input:input instanceof URL?input.href:input.url;
  if(url==='https://fixture.cloudflareaccess.com/cdn-cgi/access/certs')return Promise.resolve(Response.json(keys));
  return nativeFetch(input,init);
};
