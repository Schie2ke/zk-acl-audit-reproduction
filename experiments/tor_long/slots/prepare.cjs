'use strict';
const {fs,assert,read,hash,E,decode,commit,route}=require('./core.cjs');
const {cases,byId,methods,variants,cfg,scheduled,total}=require('./experiment.cjs');
const {layout,check}=require('./layout.cjs');
(async()=>{
 await E.initPoseidon();
 const seen=new Set(),warmup=new Set(),table=['case,month,identity,mode,step,event,edits,freeze,lock,F_reason,L_reason,layout_sha256'];
 for(const c of cases){
   for(const j of [0,2]){
     const a=cfg(c,j);let prev=null,aux=null,prior=null;
     for(const [v,[op,raw]]of c.stages.entries()){
       const {rows}=layout(raw,prior,variants[j]);
       const digest=hash(JSON.stringify(check(raw,rows))).toString('hex');
       const s=commit(a,decode(JSON.stringify(rows)),v,prev);
       const f=route(a,'Freeze',prev,s,null),l=route(a,'Lock',prev,s,aux);
       for(const [k,z]of [[j,f],[j+1,l]]){
         if(!seen.has(z.type)){
           seen.add(z.type);warmup.add(JSON.stringify([c.id,k]));
         }
       }
       if(v)table.push([c.id,c.month,c.identity,variants[j],v,c.events[v-1],E.changedSlots(prev.rules,s.rules).length,f.type,l.type,f.reason||'',l.reason||'',digest].join(','));
       prev=s;aux=l.aux;prior=rows;
     }
   }
 }
 const keep=cases.map(({stages,...c})=>({...c,cohorts:c.cohorts.filter(x=>x!=='legacy')}));
 const meta={total_cases:cases.length,versions:total,scheduled,types:[...seen],warmup:[...warmup].map(JSON.parse),cases:keep};
 fs.writeFileSync('summary/trials.json',JSON.stringify(meta,null,2)+'\n');
 fs.writeFileSync('summary/timed_paths.csv',table.join('\n')+'\n');
 console.log('timed stages',total,'proofs',scheduled,'warmup',meta.warmup,meta.types);
})().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
