'use strict';
// Signed, offline research fixture. Public reproducibility keys only.
const fs=require('fs'),path=require('path'),crypto=require('crypto'),assert=require('assert/strict');
const src=process.env.ZKFW_SOURCE, E=require(path.join(src,'fw_zk_engine.cjs')), F=require(path.join(src,'fw_freeze_engine.cjs')),P=require(path.join(src,'protocol_v2.cjs'));
const R=require(path.join(src,'shared/replacement.cjs'));
const hash=b=>crypto.createHash('sha256').update(b).digest(),sha=b=>hash(b).toString('hex');
const read=f=>JSON.parse(fs.readFileSync(f,'utf8').replace(/^\uFEFF/,'')),ser=x=>JSON.stringify(x)+'\n';
function write(f,x){fs.writeFileSync(f,ser(x))}
const key=crypto.createPrivateKey({type:'pkcs8',format:'der',key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),hash('TUM753 controlled test only | ACL public signer')])});
const pub=crypto.createPublicKey(key).export({format:'pem',type:'spki'});
const modes={pure:'pure_lookup',ckpt:'ckpt_lookup',freeze:'light_freeze',lock:'strong',fc:'cert_freeze',lc:'cert',replace:'cert_freeze'};
const indices=bits=>bits.map((v,i)=>v?i:null).filter(x=>x!==null);
const {performance}=require('perf_hooks');
const c=read('case.json'),N=1024,scopeId=7531312,d=10,policyBoxes10=[E.box9to10(c.boxes[0]),E.EMPTY_BOX10.slice()];
const args={d,Q:2,b:2,K_cov:28,kMax:4,scopeId,policyBoxes10,allowInheritance:true,maxAuxUpds:8};
const seed=hash('ACL753 allowed deterministic experimental seed');
function state(id,ver,rules,prev){
 const a=P.buildStateWithPrf(d,scopeId,ver,rules,seed,prev);
 const snap=P.signSnapshotV2(key,{scope:scopeId,ver,cfg:a.cfgTree.root,ts_unix_s:1797120000+ver*10});
 snap.signature_b64=snap.signature.toString('base64');delete snap.signature;
 return {id,rules,ver,...a,snap};
}
function full(s,k){return E.buildFullCircuitInput({...args,ver:s.ver,rules:s.rules,cfgTree:s.cfgTree,cfgSalts:s.cfgSalts,rng:E.makeRng(scopeId+s.ver),backend:modes[k]})}
function delta(a,b,ck){return {...args,prevVer:a.ver,newVer:b.ver,prevRules:a.rules,newRules:b.rules,prevCfgTree:a.cfgTree,prevCfgSalts:a.cfgSalts,
    newCfgTree:b.cfgTree,newCfgSalts:b.cfgSalts,prevLocks:ck.locks,prevAuxTree:ck.auxTree,prevAuxSalts:ck.auxSalts}}
function paths(a,b,ck){
 const x=delta(a,b,ck), y={...x,kMax:2,rng:E.makeRng(scopeId+b.ver)};
 return {freeze:F.buildLightFreezeCircuitInput(x),lock:E.buildLightCircuitInput(x),fc:F.buildCertFreezeCircuitInput(y),lc:E.buildCertCircuitInput(y),replace:R.replace(x)};
}
const edits=[
 ['V1','V0',735,'restrict',1024],['V2','V1',735,'restrict',2048],['V3','V2',735,'widen',512],['V4','V3',735,'restrict',4096],
 ['V5','V4',753,'add_backup'],['V6','V5',735,'restrict',8192],['V7','V6',753,'remove_backup'],
 ['V8','V7',753,'new_allow'],['V9','V8',753,'restrict',1024],
 ['B7','V6',709,'remove_original']
];
const negatives=[['N1','V0',709,'delete'],['N2','V0',733,'delete'],['N3','V0',709,'delete_both'],['N4','V0',709,'narrow_deny'],['N5','V0',709,'demote_deny']];
function change(s,[id,prev,j,op,n]){
 const rr=structuredClone(s.rules),r=rr[j];
 if(op==='restrict'||op==='widen')r.box10[4]=n;
 else if(op==='add_backup'){rr[j]=structuredClone(rr[709]);rr[j].prio=735}
 else if(op==='new_allow'){rr[j]=structuredClone(rr[735]);rr[j].prio=754;rr[j].box10[0]=rr[j].box10[1]=3221226021;rr[j].box10[4]=0}
 else if(op==='narrow_deny')r.box10[4]=1024;
 else if(op==='demote_deny')r.prio=755;
 else{rr[j]=E.parseRuleObj({action:'DUMMY'});if(op==='delete_both')rr[733]=E.parseRuleObj({action:'DUMMY'})}
 return state(id,s.ver+1,rr,s);
}
function hit(r){return policyBoxes10.some(p=>!E.boxIsEmpty(E.boxIntersect(r.box10,p)))}
function projected(a,b){
 return E.changedSlots(a.rules,b.rules).every(i=>{
  const u=a.rules[i],v=b.rules[i];
  return u.action!=='DENY'||!hit(u)||(v.action==='DENY'&&v.prio<=u.prio&&policyBoxes10.every(p=>{const inter=E.boxIntersect(u.box10,p);return E.boxIsEmpty(inter)||E.boxContains(v.box10,inter)}))
 })
}
async function generate(save=false){
 await E.initPoseidon();const start=c.rules.map(E.parseRuleObj);assert.equal(start.length,753);assert.equal(c.id,'S10_filter_109_hull-0047');
 while(start.length<N)start.push(E.parseRuleObj({action:'DUMMY'}));
 const s0=state('V0',0,start,null),ck=full(s0,'ckpt'),init=full(s0,'pure');
 assert.equal(ck.riskyCount,9);assert.deepEqual(indices(ck.locks),[709,733]);
 const states={V0:s0},log=[],inputs={},no=[],meta={scopeId,policy:String(E.policyHash(policyBoxes10)),pub,case_digest:sha(ser(c)),log,no};
 function add(s,tasks,{pred=null,op='initial',slot=null,routes={},fails={},projectedOK=true}={}){
  const digests={},entry={id:s.id,v:s.ver,pred,op,slot,routes,fails,projectedOK,snap:s.snap,risks:tasks.pure.riskyCount,digests,locks:indices((tasks.ckpt||ck).locks),cites:{}};
  for(const [k,r]of Object.entries(tasks)){
   assert(r.ok,k+' '+s.id+' '+r.reason);const key=s.id+'_'+k;inputs[key]=r.input;digests[k]=sha(ser(r.input));
   if(r.input.cert_cite_slot)entry.cites[k]=[...new Set(r.input.cert_cite_slot.flat(Infinity).map(Number).filter(x=>x>0))].sort((a,b)=>a-b);
   if(k==='lc'){assert.equal(r.newlyLockedCount,0);assert.equal(r.input.new_aux_root,r.input.prev_aux_root)}
   if(k==='replace')entry.replacement=r.citations;
   if(save)write('inputs/'+key+'.json',r.input);
  }
  log.push(entry);
 }
 add(s0,{pure:init,ckpt:ck},{routes:{Full:'pure',Freeze:'pure',Replace:'pure',Lock:'ckpt',Hybrid:'ckpt'}});
 for(const spec of [...edits,...negatives]){
  const [id,pred,slot,op]=spec,a=states[pred],s=change(a,spec);states[id]=s;
  const t=paths(a,s,ck),pure=full(s,'pure'),check=id.startsWith('N')||id==='B7'?full(s,'ckpt'):null;
  const fails=Object.fromEntries(Object.entries(t).filter(([k,v])=>!v.ok).map(([k,v])=>[k,v.reason]));
  if(id.startsWith('N')){
   assert.equal(Object.keys(fails).length,5);assert(!pure.ok&&!check.ok);
   no.push({id,slot,op,snap:s.snap,fails:{...fails,pure:pure.reason,ckpt:check.reason}});continue;
  }
  const tasks={pure};const projectedOK=projected(a,s);
  if(id==='B7'){assert(!t.lock.ok&&!t.freeze.ok&&!t.replace.ok);tasks.ckpt=check;assert.deepEqual(indices(check.locks),[733,753])}
  if(t.freeze.ok)tasks.freeze=t.freeze;if(t.lock.ok)tasks.lock=t.lock;
  if(s.rules[slot].action==='ALLOW'&&hit(s.rules[slot])){
   tasks.fc=t.fc;tasks.lc=t.lc;assert.equal(t.lc.multiDenyCount,1);
   if(op==='restrict'){assert(t.freeze.ok&&t.lock.ok);assert(!E.buildLightCircuitInput({...delta(a,s,ck),allowInheritance:false}).ok)}
   else assert(!t.freeze.ok&&!t.lock.ok);
  }
  if(id==='V7'){tasks.replace=t.replace;assert(!projectedOK&&!t.freeze.ok&&t.lock.ok&&t.replace.ok)}
  const z=tasks.freeze?'freeze':tasks.fc?'fc':'pure',l=tasks.lock?'lock':tasks.lc?'lc':'ckpt';
  const routes={Full:'pure',Freeze:z,Replace:tasks.replace?'replace':z,Lock:l,Hybrid:tasks.freeze?'freeze':l};
  for(const k of Object.values(routes))assert(tasks[k]);
  add(s,tasks,{pred,op,slot,routes,fails,projectedOK});
 }
 if(save){write('plan.json',meta);console.log(log.map(r=>[r.id,r.op,r.risks,r.locks,Object.keys(r.digests),r.cites]));console.log(no)}
 return {meta,states,inputs,ck};
}
if(require.main===module){fs.mkdirSync('inputs',{recursive:true});generate(true).then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)})}
module.exports={generate,read,write,ser,sha,E,P,F,R,modes,delta,policyBoxes10,hit,source:src,edits,negatives};
