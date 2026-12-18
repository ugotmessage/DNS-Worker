import assert from "node:assert/strict";
import { classifyHybridRequest, hybridOrigins, isBoundAccessPoint } from "../src/router/hybrid";
const env = { PUBLIC_DOH_ORIGIN: "https://dns.example.com", ADMIN_WEB_ORIGIN: "https://admin.example.com" };
const cfg = hybridOrigins(env)!;
const key = "a".repeat(26), query = "AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE";
const req = (url: string, init?: RequestInit) => new Request(url, init);
assert.equal(classifyHybridRequest(req(cfg.doh + "/" + key + "?dns=" + query), cfg), "public-doh");
assert.equal(classifyHybridRequest(req(cfg.doh + "/" + key, {method:"POST", headers:{"Content-Type":"application/dns-message"},body:"test"}), cfg), "public-doh");
for (const path of ["/", "/api/auth/config", "/api/admin/runtime", "/setup.sh", "/assets/x.js", "/"+key, "/"+key+"?dns="+query+"&extra=1", "/"+key+"?dns="+query+"&dns="+query, "/"+key+"/?dns="+query]) {
  assert.equal(classifyHybridRequest(req(cfg.doh+path),cfg),"reject",path);
}
assert.equal(classifyHybridRequest(req(cfg.admin+"/api/auth/config"),cfg),"admin");
assert.equal(classifyHybridRequest(req(cfg.admin+"/"+key+"?dns="+query),cfg),"reject");
assert.equal(classifyHybridRequest(req(cfg.admin+"/setup.sh"),cfg),"reject");
assert.equal(classifyHybridRequest(req(cfg.admin+"/"+key,{method:"POST",body:"wrong type"}),cfg),"reject");
assert.equal(classifyHybridRequest(req(cfg.admin+"/"+key,{method:"OPTIONS"}),cfg),"reject");
assert.equal(classifyHybridRequest(req("https://other.example.com/"),cfg),"reject");
assert.equal(classifyHybridRequest(req("http://dns.example.com/"+key+"?dns="+query),cfg),"reject");
assert.equal(classifyHybridRequest(req(cfg.doh+"/abcde?dns="+query),{...cfg,allowLegacy:true}),"reject");
assert.equal(classifyHybridRequest(req(cfg.doh+"/abcde?dns="+query),cfg),"public-doh"); // DB snapshot decides eligibility.
assert.equal(hybridOrigins({}),null);
assert.throws(()=>hybridOrigins({PUBLIC_DOH_ORIGIN:env.PUBLIC_DOH_ORIGIN}));
assert.throws(()=>hybridOrigins({...env,ADMIN_WEB_ORIGIN:env.PUBLIC_DOH_ORIGIN}));
assert.throws(()=>hybridOrigins({...env,ADMIN_WEB_ORIGIN:"https://admin.example.com/x"}));
assert.equal(isBoundAccessPoint(null),false);
assert.equal(isBoundAccessPoint({}),false);
assert.equal(isBoundAccessPoint({access_point_id:"ap",unbound_access_point:true}),false);
assert.equal(isBoundAccessPoint({access_point_id:"ap",isEmergencyFallback:true}),false);
assert.equal(isBoundAccessPoint({access_point_id:"ap"}),true);
console.log("Hybrid routing tests passed");

assert.throws(()=>hybridOrigins({...env,HYBRID_ALLOW_LEGACY_TOKENS:"true"}));
