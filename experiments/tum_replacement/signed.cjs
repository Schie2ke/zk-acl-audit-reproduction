'use strict';
// Inspect signed inputs independently of proof production. No acceptance is inferred.
require('./threads.cjs');
const fs=require('fs'),crypto=require('crypto'),assert=require('assert/strict');
const {read,write,sha,ser,P,R,modes}=require('./plan.cjs');
const N=+process.env.N,M=read('plan_'+N+'.json'),profiles=read('profiles.json');
const whitelist=new Map(Object.entries(modes).map(([k,mode])=>[profiles[k+'_'+N].name,mode]));
assert.equal(whitelist.size,7);
const records={},pk=crypto.createPublicKey(M.pub);
function validate(s,k,anchor){
 if(k==='replace')R.requirePureAnchor(anchor);
 const b=fs.readFileSync('inputs/'+N+'_'+s.id+'_'+k+'.json');
 assert.equal(sha(b),s.digests[k]);const input=JSON.parse(b);
 const e={snapshot:s.snap,publicKey:pk,expectedScope:s.scopeId,expectedPolicy:M.policy,
  mode:modes[k],name:profiles[k+'_'+N].name,whitelist,anchor,input,nowUnixS:s.snap.ts_unix_s+1};
 P.checkEnvelopeV2(e);
 return {e,next:P.advanceAnchorV2(anchor,modes[k],s.snap,input)};
}
let counter=0,transitions=0;
for(const method of ['Freeze','Replace','Lock','Hybrid']){
 const states={};
 for(const s of M.log){
  const k=s.routes[method],prev=s.pred?states[s.pred]:null;
  const {e,next}=validate(s,k,prev);
  if(['Hybrid','Lock'].includes(method)){
   assert(next.aux);
   if(prev)assert.equal(next.aux===prev.aux,s.v!==9);
  }else assert(!next.aux);
  assert.equal(next.cfg,s.snap.cfg);assert.equal(next.ver,s.snap.ver);
  states[s.id]=next;
  transitions++;records[s.id+'_'+k]=s.digests[k];
  if(s.v===1||s.v===2){
    const control=method==='Freeze'?'fc':method==='Lock'?'lc':null;
    if(control){
     const other=validate(s,control,prev);
     assert.deepEqual(next,other.next);records[s.id+'_'+control]=s.digests[control];counter++;
    }
  }
 }
}
const total=M.log.reduce((x,s)=>x+Object.keys(s.digests).length,0);
assert.equal(total,58);assert.equal(Object.keys(records).length,total);
write('signed_inputs_'+N+'.json',{N,transitions,forced_controls:counter,records});
console.log(N,total,'signed inputs',transitions,'route selections',counter,'extra CERT controls');
