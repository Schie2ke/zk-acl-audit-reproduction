'use strict';
// Rebuild experimental inputs from the local fixture, group unique proofs by transition,
// and verify every schedule from its accepted predecessor. No witness files needed.
require('./threads.cjs');
const fs=require('fs'),path=require('path'),crypto=require('crypto'),assert=require('assert/strict');
const {generate,read,write,sha,ser,P,R,modes}=require('./plan.cjs');
const snark=require(path.join(process.env.ZKFW_NODE_MODULES,'snarkjs'));
async function main(){
 const {meta,states,inputs}=await generate(false);
 assert.deepEqual(read('plan.json'),meta);
 const {log,no,pub,scopeId,policy}=meta,pk=crypto.createPublicKey(pub);
 const rows=fs.readFileSync('semantics.csv','utf8').trim().split(/\r?\n/).slice(1);
 assert.equal(rows.length,16);
 for(const row of rows){
  const [id,expected]=row.split(',');
  const canon=states[id].rules.map(r=>[r.prio,r.action,...r.box10.slice(0,8),r.box10[8]+2*r.box10[9]]);
  assert.equal(sha(JSON.stringify(canon)),expected,id);
 }
 const dirs={},vks={},reg=new Map(),whitelist={};
 const zipKey=k=>'proofs/'+k+'_1024/';
 for(const k in modes){
  const base=zipKey(k);vks[k]=read(base+'vk.json');dirs[k]=read(base+'meta.json');
  const m=dirs[k];assert.equal(m.mode,modes[k]);assert.equal(m.N,1024);assert(!reg.has(m.name));
  reg.set(m.name,m.mode);whitelist[k]=sha(ser(vks[k]));
 }
 const anchor0={ver:'0',ts_unix_s:log[0].snap.ts_unix_s,cfg:log[0].snap.cfg};
 const root=inputs.V0_ckpt.aux_root[0],locked0={...anchor0,aux:root};
 const records=new Map(),unique=new Set(),verifiedIds=[];
 let sigControls=0,staleControls=0,carry=0;
 function env(s,k,anchor,input){
  if(k==='replace')R.requirePureAnchor(anchor);
  return {snapshot:s.snap,publicKey:pk,expectedScope:scopeId,expectedPolicy:policy,
  mode:modes[k],name:dirs[k].name,whitelist:reg,anchor,input,nowUnixS:s.snap.ts_unix_s+1}}
 function key(s,k,t){return s.id+'_'+k+'_'+t}
 const warm={freeze:'V1',lock:'V1',lc:'V1',fc:'V1',replace:'V7'};
 for(const s of log){
  const ks=Object.keys(s.digests);
  for(const k of ks){
   const x=inputs[s.id+'_'+k],mode=modes[k],isLock=['lock','lc','ckpt'].includes(k);
   const a=s.pred?log.find(u=>u.id===s.pred):null;
   const prev=a?{ver:a.snap.ver,cfg:a.snap.cfg,ts_unix_s:a.snap.ts_unix_s,...(isLock?{aux:root}:{})}:null;
   const e=env(s,k,prev,x);
   P.checkEnvelopeV2(e);
   if(k==='replace'){
    // Keep the same signed transition and vary only the predecessor type.
    assert.throws(()=>env(s,k,{...prev,aux:root},x),/REPLACE_REQUIRES_PURE_ANCHOR/);
    assert.throws(()=>env(s,k,null,x),/REPLACE_REQUIRES_PURE_ANCHOR/);
   }
   for(const t of (!s.v?[0]:warm[k]===s.id?[0,1,2,3,4,5]:[1,2,3,4,5])){
    const z=read(zipKey(k)+'step_'+s.id+'_'+t+'.json');
    assert.equal(z.k,k);assert.equal(z.mode,mode);assert.equal(z.id,s.id);
    assert.equal(z.trial,t);assert.equal(z.ver,s.v);
    assert.equal(z.phase,!s.v?'init':t?'update':'warmup');
    assert.equal(z.order,t?(ks.indexOf(k)+ks.length*6-t+1)%ks.length+1:0);
    assert.equal(z.digest,s.digests[k]);assert.equal(z.digest,sha(ser(x)));
    assert.equal(z.constraints,dirs[k].constraints);assert.equal(z.crypto_ms,z.witness_ms+z.prove_ms+z.verify_ms);
    assert(z.r1cs_ms>0&&z.prove_ms>=z.r1cs_ms);
    const digest=sha(JSON.stringify(z.proof));assert(!unique.has(digest));unique.add(digest);
    P.checkSignalsV2(mode,z.publicSignals,x);assert(await snark.groth16.verify(vks[k],z.publicSignals,z.proof));
    const changed={...s.snap,cfg:String(BigInt(s.snap.cfg)^1n)};
    assert.throws(()=>P.checkEnvelopeV2({...e,snapshot:changed}),/INVALID_CP_SIGNATURE/);sigControls++;
    if(s.v&&!['pure','ckpt'].includes(k)){
     assert.throws(()=>P.checkEnvelopeV2({...e,anchor:{...prev,cfg:'0'}}),/ANCHOR_MISMATCH/);staleControls++;
    }
    records.set(key(s,k,t),z);verifiedIds.push(digest);
   }
  }
 }
 // Reuse a verified record only for an identical input and round.
 const routes=[];
 for(let t=1;t<=5;t++)for(const method of ['Full','Freeze','Replace','Lock','Hybrid']){
  const accepted={};
  for(const s of log){
   const k=s.routes[method],z=records.get(key(s,k,s.v?t:0)),x=inputs[s.id+'_'+k];
   const a=s.pred?accepted[s.pred]:null,e=env(s,k,a,x);
   assert.equal(z.digest,sha(ser(x)));P.checkEnvelopeV2(e);P.checkSignalsV2(modes[k],z.publicSignals,x);
   const next=P.advanceAnchorV2(a,modes[k],s.snap,x);
   assert.equal(next.cfg,s.snap.cfg);assert.equal(next.ver,s.snap.ver);
   if(['Lock','Hybrid'].includes(method)){
    if(s.id==='B7'){assert(next.aux&&next.aux!==root);assert.equal(next.aux,inputs.B7_ckpt.aux_root[0])}
    else assert.equal(next.aux,root);
    if(k==='freeze'){assert.equal(next.aux,a.aux);carry++}
   }else assert.equal(next.aux,undefined);
   accepted[s.id]=next;
   routes.push({trial:t,method,id:s.id,prev:s.pred,k,hash:z.digest,next});
  }
 }
 const failures=[];
 for(const s of no){
  for(const k of ['pure','ckpt']){
   const a=k==='pure'?anchor0:locked0;
   const z=records.get('V0_'+k+'_0'),x=inputs['V0_'+k],unchanged=JSON.stringify(a);
   // A reproducible negative control: the old proof cannot be rebound to a signed unsafe successor.
   const y={...x,ver:s.snap.ver,cfg_root:s.snap.cfg};
   const signals=z.publicSignals.slice();signals[1]=s.snap.ver;signals[2]=s.snap.cfg;
   P.checkEnvelopeV2(env(s,k,a,y));P.checkSignalsV2(modes[k],signals,y);
   const valid=await snark.groth16.verify(vks[k],signals,z.proof);
   let after=a;if(valid)after=P.advanceAnchorV2(a,modes[k],s.snap,y);
   assert(!valid&&JSON.stringify(after)===unchanged);
   failures.push({id:s.id,k,valid,retained:after.cfg===a.cfg});
  }
 }
 const n=Object.keys(modes).reduce((n,k)=>n+fs.readdirSync(zipKey(k)).filter(f=>f.startsWith('step_')).length,0);
 assert.equal(n,unique.size);assert.equal(n,202);assert.equal(carry,30);
 write('route_checks.json',routes);
 const result={unique:n,signature_rejections:sigControls,stale_anchor_rejections:staleControls,hybrid_retained:carry,checked_routes:routes.length,negativeControls:failures,vk_hashes:whitelist};
 write('checks.json',result);console.log(JSON.stringify(result));
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
