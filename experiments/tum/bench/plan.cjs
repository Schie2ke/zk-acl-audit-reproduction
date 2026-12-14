'use strict';
// Public, reproducible benchmark fixture. Never use the demonstration keys or salts in deployment.
const fs=require('fs'),path=require('path'),crypto=require('crypto'),assert=require('assert/strict');
const src=process.env.ZKFW_SOURCE, E=require(path.join(src,'fw_zk_engine.cjs')), F=require(path.join(src,'fw_freeze_engine.cjs')),P=require(path.join(src,'protocol_v2.cjs'));
const hash=b=>crypto.createHash('sha256').update(b).digest(), sha=b=>hash(b).toString('hex');
const read=f=>JSON.parse(fs.readFileSync(f,'utf8').replace(/^\uFEFF/,'')),serialize=x=>JSON.stringify(x)+'\n',write=(f,x)=>fs.writeFileSync(f,serialize(x),{flag:'wx'});
const modes={pure:'pure_lookup',ckpt:'ckpt_lookup',freeze:'light_freeze',lock:'strong'};
const key=crypto.createPrivateKey({type:'pkcs8',format:'der',key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),hash('TUM controlled test only | ACL public signer')])});
const pub=crypto.createPublicKey(key).export({format:'pem',type:'spki'});
function box(b){
 assert.equal(b.length,9); assert(b.every(Number.isSafeInteger));assert([1,2,3].includes(b[8]));
 for(let i=0;i<8;i+=2)assert(0<=b[i]&&b[i]<=b[i+1]&&b[i+1]<=(i<4?4294967295:65535));
 return E.box9to10(b);
}
function build(c){
 const {id,N,rules,boxes}=c;
 assert(typeof id==='string'&&id.length);assert([256,512,1024,2048].includes(N));assert(rules.length<=N);assert([1,2].includes(boxes.length));
 const d=Math.log2(N),scopeId=1+(hash('TUM ACL scope | '+id).readUInt32BE(0)%2147483646);
 const seed=hash('public salt key | '+id),policyBoxes10=boxes.map(box);
 while(policyBoxes10.length<2)policyBoxes10.push(E.EMPTY_BOX10.slice());
 const start=rules.map((r,i)=>{
  assert(['ALLOW','DENY'].includes(r.action));assert(Number.isSafeInteger(r.prio)&&r.prio>=0&&r.prio<65536);
  assert(i===0||r.prio>=rules[i-1].prio);box(r.box);return E.parseRuleObj(r);
 });
 while(start.length<N)start.push(E.parseRuleObj({action:'DUMMY'}));
 const slot=start.findIndex(r=>r.action==='ALLOW'&&r.box10[4]===0&&r.box10[5]===65535);
 assert(slot>=0,id+' no ALLOW with all source ports');
 const end=start.slice();end[slot]={...start[slot],box10:start[slot].box10.slice()};end[slot].box10[4]=1024;
 assert.deepEqual(E.changedSlots(start,end),[slot]);assert(E.boxContains(start[slot].box10,end[slot].box10));
 const args={d,Q:2,b:2,K_cov:28,kMax:4,scopeId,policyBoxes10,allowInheritance:true};
 function state(rules,ver,prev){
  const a=P.buildStateWithPrf(d,scopeId,ver,rules,seed,prev);
  const snap=P.signSnapshotV2(key,{scope:scopeId,ver,cfg:a.cfgTree.root,ts_unix_s:1797120000+ver*10});
  snap.signature_b64=snap.signature.toString('base64');delete snap.signature;
  return {rules,ver,...a,snap};
 }
 const a=state(start,0,null),b=state(end,1,a);
 assert.equal(P.statelessRecomputeRoot(d,scopeId,end,b.modVers,seed),b.cfgTree.root);
 function full(s,k){
  const r=E.buildFullCircuitInput({...args,ver:s.ver,rules:s.rules,cfgTree:s.cfgTree,cfgSalts:s.cfgSalts,rng:E.makeRng(scopeId),backend:modes[k]});
  assert(r.ok,id+' '+k+' v'+s.ver+' '+r.reason);return r;
 }
 const ck=full(a,'ckpt'),initial=full(a,'pure'),pure=full(b,'pure');
 assert.equal(initial.riskyCount,ck.riskyCount);
 const delta={...args,prevVer:0,newVer:1,prevRules:start,newRules:end,prevCfgTree:a.cfgTree,prevCfgSalts:a.cfgSalts,
    newCfgTree:b.cfgTree,newCfgSalts:b.cfgSalts,prevLocks:ck.locks,prevAuxTree:ck.auxTree,prevAuxSalts:ck.auxSalts};
 const freeze=F.buildLightFreezeCircuitInput(delta),lock=E.buildLightCircuitInput(delta);
 assert(freeze.ok,id+' freeze '+freeze.reason);assert(lock.ok,id+' lock '+lock.reason);
 const inputs={ckpt0:ck.input,pure0:initial.input,pure1:pure.input,freeze1:freeze.input,lock1:lock.input};
 const digests=Object.fromEntries(Object.entries(inputs).map(([k,v])=>[k,sha(serialize(v))]));
 const hit=r=>policyBoxes10.some(p=>!E.boxIsEmpty(E.boxIntersect(p,r.box10)));
 const meta={id,N,active:rules.length,source_hash:sha(serialize(c)),scopeId,policy:String(E.policyHash(policyBoxes10)),policyBoxes10,
   Q:2,b:2,K_cov:28,kMax:4,slot,pre:start[slot],post:end[slot],edited_risk_before:hit(start[slot]),edited_risk_after:hit(end[slot]),
   risks_before:ck.riskyCount,risks_after:pure.riskyCount,locks:ck.locks.reduce((a,b)=>a+b,0),aux:String(ck.auxTree.root),
   snapshots:[a.snap,b.snap],pub,digests,tag:sha('TUM ACL case | '+id).slice(0,16)};
 return {meta,inputs};
}
async function generate(file){
 await E.initPoseidon(); const cases=read(file);assert(Array.isArray(cases)&&cases.length);
 const entries=cases.map(build);
 for(const k of ['scopeId','id','tag'])assert.equal(new Set(entries.map(x=>x.meta[k])).size,entries.length);
 return entries;
}
if(require.main===module)generate(process.argv[2]||'../bench_cases.json').then(es=>{
 fs.mkdirSync('inputs');
 for(const {meta,inputs} of es){
  for(const [k,v] of Object.entries(inputs))write('inputs/'+meta.tag+'_'+k+'.json',v);
  console.log(meta.id,meta.N,meta.active,'slot',meta.slot,'risks',meta.risks_before,meta.risks_after,'locks',meta.locks,'hit',meta.edited_risk_after);
 }
 write('plan.json',es.map(e=>e.meta));
}).then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
module.exports={generate,read,write,modes,sha,P};
