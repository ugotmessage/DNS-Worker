/** CPU-profile-guided SQL A/B: fresh AP validation, synthetic fixture only. */
import fs from 'node:fs';
import {performance} from 'node:perf_hooks';
import {createSyntheticFixture,cleanupSyntheticFixture} from './synthetic_db';
import {ProfileModel} from '../../src/models/profile';
import {summarizeLatencies} from './shared';
async function main(){
 const output=process.argv[2];if(!output)throw Error('Output JSON path required');
 const fixture=await createSyntheticFixture();const model=new ProfileModel(fixture.db as any);const results:any[]=[];
 try{
  const prepare=fixture.db.prepare.bind(fixture.db);let captured='';
  (fixture.db as any).prepare=(sql:string)=>{if(/FROM access_points/i.test(sql))captured=sql;return prepare(sql)};
  const modes=[['general_union',()=>model.findByKey(fixture.accessToken)],['strict_bound_ap',()=>model.findBoundAccessPointByToken(fixture.accessToken)]] as const;
  const plans:any={};
  for(const [name,call]of modes){await call();const sql=captured;const params=name==='general_union'?[fixture.accessToken,fixture.accessToken,fixture.accessToken]:[fixture.accessToken];plans[name]=(await prepare('EXPLAIN QUERY PLAN '+sql).bind(...params).all()).results;for(let i=0;i<100;i++)await call()}
  for(let trial=1;trial<=3;trial++)for(const [name,call]of (trial%2?modes:[...modes].reverse())){
   const samples:number[]=[];const cpu=process.cpuUsage();const start=performance.now();
   for(let i=0;i<5000;i++){const t=performance.now();const row=await call();if(row?.id!==fixture.profileId||row.access_point_id!==fixture.accessPointId)throw Error('Identity mismatch');samples.push(performance.now()-t)}
   const usage=process.cpuUsage(cpu);results.push({mode:name,trial,n:5000,latency:summarizeLatencies(samples),cpu_user_us:usage.user,cpu_system_us:usage.system,wall_ms:performance.now()-start});
  }
  fs.writeFileSync(output,JSON.stringify({runtime:process.version,bun:process.versions.bun??null,synthetic:true,per_request_db_validation:true,results,query_plans:plans},null,2));console.log('Synthetic AP SQL comparison completed; identities verified');
 }finally{cleanupSyntheticFixture(fixture)}
}
main().catch(()=>{console.error('AP SQL probe failed; details withheld');process.exitCode=1});
