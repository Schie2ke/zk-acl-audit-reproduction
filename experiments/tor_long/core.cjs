'use strict';
require('./threads.cjs');
const path=require('path'),fs=require('fs'),crypto=require('crypto'),assert=require('assert/strict');
const src=process.env.ZKFW_SOURCE;
const load=f=>require(path.join(src,f+'.cjs'));
const E=load('fw_zk_engine'),F=load('fw_freeze_engine'),P=load('protocol_v2'),R=load('shared/replacement');
const snark=require(path.join(process.env.ZKFW_NODE_MODULES,'snarkjs'));
const read=f=>JSON.parse(fs.readFileSync(f,'utf8')), hash=v=>crypto.createHash('sha256').update(v).digest();
const data=read('data/cases.json'),boxes=data.policy.map(E.box9to10);
const key=crypto.createPrivateKey({format:'der',type:'pkcs8',key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),hash('Tor 32 offline replay ONLY signed test material')])});
const pub=crypto.createPublicKey(key);
const modes={pure:'pure_lookup',ckpt:'ckpt_lookup',lock:'strong',freeze:'light_freeze',replace:'light_freeze'};
const whitelist=new Map(Object.entries(modes)); // REPLACE has separate key and same 6 public fields, only pure anchors.
const layouts=load('shared/public_signals').LAYOUTS;
function config(c){
 const scopeId=940000+c.id;
 return {d:5,Q:4,kMax:4,b:0,K_cov:8,scopeId,policyBoxes10:boxes,policy:String(E.policyHash(boxes)),seed:hash('Lab test scope salt'+scopeId),allowInheritance:true};
}
function decode(b){
 const x=JSON.parse(b);assert(x.length<=32);
 const a=x.map(E.parseRuleObj);
 while(a.length<32)a.push(E.parseRuleObj({action:'DUMMY'}));
 return a;
}
function commit(a,rules,ver,prev){
 const o=P.buildStateWithPrf(5,a.scopeId,ver,rules,a.seed,prev);
 return {rules,ver,...o};
}
function sign(a,s){
 const n=s.rules.filter(x=>x.action==='ALLOW'&&x.box10[8]===1&&x.box10[9]===1).length;
 const sh=P.signSnapshotV2(key,{scope:a.scopeId,ver:s.ver,cfg:s.cfgTree.root,ts_unix_s:Math.floor(Date.now()/1000),unprojected_allow_count:n});
 sh.signature_b64=sh.signature.toString('base64');delete sh.signature;return sh;
}
function route(a,method,prev,s,aux,force=false){
 const locked=['Lock','Hybrid-FL'].includes(method);
 function full(){
  const type=locked?'ckpt':'pure';
  const r=E.buildFullCircuitInput({...a,ver:s.ver,rules:s.rules,cfgTree:s.cfgTree,cfgSalts:s.cfgSalts,rng:E.makeRng(32109+a.scopeId+s.ver),backend:modes[type]});
  assert(r.ok,r.reason); return {type,r,aux:locked?r:null};
 }
 if(!prev||force||method==='FULL-PURE')return full();
 const opts={...a,prevVer:prev.ver,newVer:s.ver,prevRules:prev.rules,prevCfgTree:prev.cfgTree,prevCfgSalts:prev.cfgSalts,prevLocks:aux?.locks,prevAuxTree:aux?.auxTree,prevAuxSalts:aux?.auxSalts,newRules:s.rules,newCfgTree:s.cfgTree,newCfgSalts:s.cfgSalts};

 // All five methods use the same 32-slot, four-edit profile. A failed
 // incremental check falls back to its matching full proof, without deleting the edit.
 if(method!=='Lock'){
  const r=F.buildLightFreezeCircuitInput(opts);
  if(r.ok)return {type:'freeze',r,aux};
  const failed=r.reason;
  assert(['BATCH_EXCEEDS_K_MAX','REQUIRES_CERT_RISKY_ALLOW','RISKY_DENY_ACTION','RISKY_DENY_DEMOTE','RISKY_DENY_NARROW'].includes(failed),failed);
  if(failed==='BATCH_EXCEEDS_K_MAX')return {...full(),reason:failed};
  if(method==='Freeze-Replace'){
   const z=R.replace(opts);
   if(z.ok)return {type:'replace',r:z,aux:null};
   assert(['ALLOW_REQUIRES_CERT','NO_EARLIER_SINGLE_LEAF'].includes(z.reason),z.reason);
   return {...full(),reason:z.reason};
  }
  if(!locked)return {...full(),reason:failed};
 }
 const r=E.buildLightCircuitInput(opts);
 if(r.ok)return {type:'lock',r,aux};
 assert(['BATCH_EXCEEDS_K_MAX','REQUIRES_CERT_RISKY_ALLOW','LOCKED_DENY_ACTION','LOCKED_DENY_DEMOTE','LOCKED_DENY_NARROW'].includes(r.reason),r.reason);
 return {...full(),reason:r.reason};
}
function fields(type,arr){
 const l=layouts[modes[type]];assert(l&&l.length===arr.length);
 return Object.fromEntries(l.map((f,j)=>[f,arr[j]]));
}
async function verify(a,anchor,b,vks,clock){
 const {snapshot,type,proof,publicSignals}=b,mode=modes[type],x=fields(type,publicSignals);
 if(type==='replace')assert(anchor&&!anchor.aux);
 P.checkEnvelopeV2({snapshot,publicKey:pub,expectedScope:a.scopeId,expectedPolicy:a.policy,name:type,whitelist,mode,input:x,anchor,nowUnixS:clock,projectionMode:'strict_fail_closed'});
 const v=await snark.groth16.verify(vks[type],publicSignals,proof);assert(v);
 return P.advanceAnchorV2(anchor,mode,snapshot,x);
}
module.exports={pub,fs,path,assert,read,hash,E,P,snark,data,modes,config,decode,commit,sign,route,verify,fields};
