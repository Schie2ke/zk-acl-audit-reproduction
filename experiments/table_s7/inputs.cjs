'use strict';
const fs=require('fs'),path=require('path'),crypto=require('crypto'),assert=require('assert/strict');
const src=process.env.ZKFW_SOURCE;
const load=x=>require(path.join(src,x+'.cjs'));
const E=load('fw_zk_engine'),F=load('fw_freeze_engine'),P=load('protocol_v2');
const C=load('shared/public_signals');
const read=f=>JSON.parse(fs.readFileSync(f,'utf8'));
const bytes=x=>Buffer.from(JSON.stringify(x));
const hex=b=>crypto.createHash('sha256').update(b).digest('hex');
const root=x=>x.cfgTree.root.toString();
const fixture=read('fixtures.json');
function rulesOf(rows,N){const r=rows.map(E.parseRuleObj);while(r.length<N)r.push(E.parseRuleObj({action:'DUMMY'}));return r}
async function plan(N){
 await E.initPoseidon();
 const f=fixture[N],d=Math.log2(N),scopeId=70000+N;
 const args={d,Q:f.Q,b:N===16?0:2,kMax:4,maxAuxUpds:8,allowInheritance:true,scopeId,
             policyBoxes10:f.boxes.map(E.box9to10),K_cov:N===16?4:N===64?12:28};
 const seed=crypto.createHash('sha256').update('S7 research-only TUM fixture '+N).digest();
 const states=[];
 for(let i=0;i<f.states.length;i++){
  const rules=rulesOf(f.states[i],N);
  states.push({rules,ver:i,...P.buildStateWithPrf(d,scopeId,i,rules,seed,i?states[i-1]:null)});
 }
 const [s0,s1,s2]=states;
 function full(backend){return E.buildFullCircuitInput({...args,backend,ver:0,rules:s0.rules,cfgTree:s0.cfgTree,cfgSalts:s0.cfgSalts,rng:E.makeRng(scopeId)})}
 const ck=full('ckpt_lookup'),outputs={pure_lookup:full('pure_lookup'),ckpt_lookup:ck};
 function delta(a,b){return {...args,prevRules:a.rules,prevVer:a.ver,prevCfgTree:a.cfgTree,prevCfgSalts:a.cfgSalts,
          prevLocks:ck.locks,prevAuxTree:ck.auxTree,prevAuxSalts:ck.auxSalts,
          newRules:b.rules,newVer:b.ver,newCfgTree:b.cfgTree,newCfgSalts:b.cfgSalts,rng:E.makeRng(scopeId+b.ver)}}
 const l=delta(s0,s1);
 outputs.strong=E.buildLightCircuitInput(l);outputs.light_freeze=F.buildLightFreezeCircuitInput(l);
 if(s2){
    const x={...delta(s1,s2),kMax:2};
    outputs.cert=E.buildCertCircuitInput(x);outputs.cert_freeze=F.buildCertFreezeCircuitInput(x);
 }
 const out={};
 for(const [mode,o]of Object.entries(outputs)){
   assert(o.ok,mode+' '+o.reason);
   const x=o.input,v=Number(x.ver??x.new_ver);
   assert.equal(String(x.cfg_root??x.new_cfg_root),root(states[v]));
   if(v)assert.equal(String(x.prev_cfg_root),root(states[v-1]));
   if(x.prev_aux_root!==undefined)assert.equal(String(x.prev_aux_root),String(ck.input.aux_root));
   out[mode]=x;
 }
 return out;
}
if(require.main===module)(async()=>{for(const n of [16,64,256]){const x=await plan(n);console.log(n,Object.keys(x),Object.keys(x).map(k=>C.LAYOUTS[k].length))}})().catch(e=>{console.error(e);process.exitCode=1});
module.exports={plan,read,bytes,hex,root,rulesOf,fixture,E,P,C};
