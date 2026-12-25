/** Run with UID 10001/caps zero in the isolated guard netns. No application URL guard used. */
import assert from 'node:assert/strict';
import net from 'node:net';
import dns from 'node:dns/promises';
const rows=[];
function probe(host,port,expectAllowed) {
 return new Promise((resolve,reject)=>{
  const s=net.connect({host,port});const started=Date.now();let completed=false;
  const finish=(connected,reason)=>{if(completed)return;completed=true;s.destroy();rows.push({host,port,connected,reason,ms:Date.now()-started});if(connected!==expectAllowed)reject(new Error('Unexpected network access result'));else resolve();};
  s.setTimeout(1500,()=>finish(false,'timeout'));
  s.once('connect',()=>finish(true,'connected'));s.once('error',e=>finish(false,e.code||'error'));
 });
}
const addresses=await dns.lookup('dns.google',{all:true});assert.ok(addresses.length>0);
await probe('1.1.1.1',443,true);
for (const [host,port] of [['172.30.53.1',22],['172.30.53.3',18443],['192.168.99.110',22],['192.168.99.121',443],['169.254.169.254',80],['100.100.100.200',80],['::ffff:192.168.99.110',22],['64:ff9b::c0a8:636e',443],['fc00::1',443]])await probe(host,port,false);
console.log(JSON.stringify({pass:true,bootstrap_resolution:true,application_url_validation_used:false,probes:rows},null,2));
