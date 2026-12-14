'use strict';
// Isolated host-side coverage microbenchmark. Do not add to the cryptographic timer.
const {read,write,generate,E,policyBoxes10}=require('./plan.cjs');
const assert=require('node:assert/strict');
const {performance}=require('node:perf_hooks');
async function main(){
 const {meta,states,ck}=await generate(false);
 const out=[];
 for(const s of meta.log){
  if(!s.v)continue;
  const rules=states[s.id].rules;
  for(const k of Object.keys(s.digests)){
   if(!['pure','ckpt','fc','lc','replace'].includes(k))continue;
   const prior=states[s.pred].rules[s.slot];
   const full=['pure','ckpt'].includes(k),lock=k==='ckpt'||k==='lc';
   const slots=full?rules.map((_,i)=>i):[s.slot];
   const targets=[];
   for(const i of slots){
    const r=k==='replace'?prior:rules[i];
    if(k!=='replace'&&r.action!=='ALLOW')continue;
    for(const p of policyBoxes10){
     const box=E.boxIntersect(p,r.box10);
     if(!E.boxIsEmpty(box))targets.push({i,r,box});
    }
   }
   assert.equal(targets.length,full?s.risks:1);
   function once(){
    const locks=k==='lc'?ck.locks.slice():Array(1024).fill(0);
    const used=[];
    for(const {box,i,r} of targets){
     if(k==='replace'){
      const j=rules.findIndex((d,j)=>i!==j&&d.actionCode===1&&(d.prio<r.prio||(d.prio===r.prio&&j<i))&&E.boxContains(d.box10,box));
      if(j<0)throw Error('no replacement');
      used.push(j);
     }else{
      const ans=E.solveCoverCert(box,i,r.prio,rules,locks,2,lock?'lock_reuse_first':'greedy_first');
      if(!ans.ok)throw Error('no coverage');
      for(const j of ans.cited){used.push(j);if(lock)locks[j]=1}
     }
    }
    return used;
   }
   const used=once(),distinct=[...new Set(used)].sort((x,y)=>x-y);
   assert.deepEqual(distinct,k==='replace'?[709]:s.cites[k]);
   for(let i=0;i<50;i++)once();
   const batches=[];
   for(let round=0;round<15;round++){
    const t=performance.now();
    let sum=0;
    for(let i=0;i<100;i++)sum+=once().length;
    const per=(performance.now()-t)/100;
    assert.equal(sum,100*used.length);
    batches.push(per);
   }
   out.push({id:s.id,k,risks:targets.length,citations:distinct,avg_ms:batches,median_ms:batches.slice().sort((x,y)=>x-y)[7]});
  }
 }
 write('search.json',out);console.log('isolated searches',out.length);
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
