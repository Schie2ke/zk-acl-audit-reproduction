'use strict';
// Signed, offline research fixture. Public reproducibility keys only.
const fs=require('fs'),path=require('path'),crypto=require('crypto'),assert=require('assert/strict');
const src=process.env.ZKFW_SOURCE, E=require(path.join(src,'fw_zk_engine.cjs')), F=require(path.join(src,'fw_freeze_engine.cjs')),P=require(path.join(src,'protocol_v2.cjs'));
const R=require(path.join(src,'shared/replacement.cjs'));
const hash=b=>crypto.createHash('sha256').update(b).digest(),sha=b=>hash(b).toString('hex');
const read=f=>JSON.parse(fs.readFileSync(f,'utf8').replace(/^\uFEFF/,'')),ser=x=>JSON.stringify(x)+'\n';
function write(f,x){fs.writeFileSync(f,ser(x))}
const key=crypto.createPrivateKey({type:'pkcs8',format:'der',key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),hash('TUM clean-up controlled test only | ACL public signer')])});
const pub=crypto.createPublicKey(key).export({format:'pem',type:'spki'});
const modes={pure:'pure_lookup',ckpt:'ckpt_lookup',freeze:'light_freeze',lock:'strong',fc:'cert_freeze',lc:'cert',replace:'cert_freeze'};
const indices=bits=>bits.map((v,i)=>v?i:null).filter(x=>x!==null);
const {performance}=require('perf_hooks');
const N=+process.env.N,d=Math.log2(N),c=read('cases.json')[N],small=N===256;
const extra=small?[3221225984,3221226239,2208239593,2208239593,0,65535,11,11,3]:[2208239410,2208240671,2208240702,2208240702,0,65535,11,11,3];
const policyBoxes10=[...c.boxes,extra].map(E.box9to10);
const targets=small?[244,245,246,247]:[710,713,719,722],allow=small?39:735,critical=small?0:709,replica=small?249:754;
async function generate(save=false){
 await E.initPoseidon();
 const states={},log=[],inputs={},no=[],meta={N,policy:String(E.policyHash(policyBoxes10)),pub,case_digest:sha(ser(c)),extra,targets,log,no};
 for(const arm of ['U','E']){
 const early=arm==='E',scopeId=N*10+1+Number(early),seed=hash('TUM clean-up public fixture '+scopeId);
 const args={d,Q:2,b:2,K_cov:28,kMax:4,scopeId,policyBoxes10,allowInheritance:true,maxAuxUpds:8};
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

function hit(r){return policyBoxes10.some(p=>!E.boxIsEmpty(E.boxIntersect(r.box10,p)))}
function projected(a,b){
 return E.changedSlots(a.rules,b.rules).every(i=>{
  const u=a.rules[i],v=b.rules[i];
  return u.action!=='DENY'||!hit(u)||(v.action==='DENY'&&v.prio<=u.prio&&policyBoxes10.every(p=>{const inter=E.boxIntersect(u.box10,p);return E.boxIsEmpty(inter)||E.boxContains(v.box10,inter)}))
 })
}

 const start=c.rules.map(E.parseRuleObj);
 if(small){
   for(const r of start)r.prio++;
   for(let i=0;i<4;i++){
     const b=[...extra];b[0]+=128*(i>>1);b[1]=b[0]+127;b[8]=1+i%2;
     start.push(E.parseRuleObj({prio:246+i,action:'DENY',box:b}));
   }
 }
 if(early)start.push(E.parseRuleObj({prio:small?245:710,action:'DENY',box:extra.slice()}));
 while(start.length<N)start.push(E.parseRuleObj({action:'DUMMY'}));
 const hits=start.flatMap((r,i)=>r.action!=='DUMMY'&&!E.boxIsEmpty(E.boxIntersect(r.box10,policyBoxes10[1]))?[i]:[]);
 assert.deepEqual(hits,early?[...targets,small?248:753]:targets);
 const s0=state(arm+0,0,start,null),ck=full(s0,'ckpt'),init=full(s0,'pure');
 states[s0.id]=s0;assert.deepEqual(indices(ck.locks),small?[0]:[709,733]);assert.equal(ck.riskyCount,small?10:9);
 function record(s,tasks,op,pred,routes,fails={},projectedOK=true){
   let digests={},entry={id:s.id,scopeId,v:s.ver,pred,op,routes,fails,projectedOK,snap:s.snap,risks:ck.riskyCount,digests,locks:indices((tasks.ckpt||ck).locks),slots:pred?E.changedSlots(states[pred].rules,s.rules):[]};
   for(const [k,r] of Object.entries(tasks)){
    assert(r.ok,k+' '+s.id+' '+r.reason);const key=N+'_'+s.id+'_'+k;inputs[key]=r.input;digests[k]=sha(ser(r.input));
    if(k==='lc'){assert.equal(r.newlyLockedCount,0);assert.equal(r.input.new_aux_root,r.input.prev_aux_root);entry.multi=r.multiDenyCount}
    if(k==='replace')entry.replacement=r.citations;
    if(save)write('inputs/'+key+'.json',r.input);
   }
   for(const k of Object.values(routes))assert(tasks[k]);log.push(entry);
   if(save)console.log(N,s.id,Object.keys(tasks).join('/'),entry.locks);
 }
 record(s0,{pure:init,ckpt:ck},'initial',null,{Freeze:'pure',Replace:'pure',Lock:'ckpt',Hybrid:'ckpt'});
 for(const j of [1,2,3,4,5,6,7,8,9,'B','N']){
   let id=arm+j,pred=arm+(j==='B'?3:j==='N'?7:j-1),a=states[pred],rr=structuredClone(a.rules);
   const op=j==='B'?'batch':j==='N'?'unsafe deletion':['','narrow','later','widen','delete','delete','delete','delete','replica','refresh'][j];
   if(j===1||j===3)rr[allow].box10[4]=j===1?1024:512;
   else if(j===2)rr[allow].prio=small?250:755;
   else if(j===8){rr[replica]=structuredClone(rr[critical]);rr[replica].prio=small?(early?1:3):(early?709:735)}
   else for(const i of j==='B'?targets:[j===9||j==='N'?critical:targets[j-4]])rr[i]=E.parseRuleObj({action:'DUMMY'});
   const s=state(id,a.ver+1,rr,a);states[id]=s;
   const t=paths(a,s,ck),fails=Object.fromEntries(Object.entries(t).filter(([k,v])=>!v.ok).map(([k,v])=>[k,v.reason]));
   if(j==='N'){
     const pure=full(s,'pure'),check=full(s,'ckpt');
     assert.equal(Object.keys(fails).length,5);assert(!pure.ok&&!check.ok);
     no.push({id,scopeId,pred,snap:s.snap,fails:{...fails,pure:pure.reason,ckpt:check.reason}});continue;
   }
   const tasks={},proj=projected(a,s);
   if(t.freeze.ok)tasks.freeze=t.freeze;if(t.lock.ok)tasks.lock=t.lock;
   if(j<=3){
    tasks.fc=t.fc;tasks.lc=t.lc;
    assert.equal(t.freeze.ok,j<3);assert.equal(t.lock.ok,j<3);
    if(j<3)assert(!E.buildLightCircuitInput({...delta(a,s,ck),allowInheritance:false}).ok);
   }else if(j===8)assert(t.freeze.ok&&t.lock.ok);
   else{
    if(save)console.log('tests',id,t.replace.ok,fails.replace);
    assert(!proj&&!t.freeze.ok&&!t.fc.ok);assert.equal(t.lock.ok,j!==9);
    assert.equal(t.replace.ok,early);
    if(early)tasks.replace=t.replace;
    tasks.pure=full(s,'pure');
    if(j===9){assert(!t.lc.ok);tasks.ckpt=full(s,'ckpt');assert.deepEqual(indices(tasks.ckpt.locks),small?[replica]:[733,replica])}
   }
   const z=tasks.freeze?'freeze':tasks.fc?'fc':'pure',l=tasks.lock?'lock':tasks.lc?'lc':'ckpt';
   record(s,tasks,op,pred,{Freeze:z,Replace:tasks.replace?'replace':z,Lock:l,Hybrid:tasks.freeze?'freeze':l},fails,proj);
 }
 assert.deepEqual(states[arm+'B'].rules,states[arm+'7'].rules);
 }
 if(save)write('plan_'+N+'.json',meta);
 return {meta,states,inputs};
}
if(require.main===module){fs.mkdirSync('inputs',{recursive:true});generate(true).then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)})}
module.exports={generate,read,write,ser,sha,E,P,F,R,modes,policyBoxes10,source:src};
