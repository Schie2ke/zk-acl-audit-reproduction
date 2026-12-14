'use strict';
const {layout,check}=require('./layout.cjs');
const {fs,assert,read,hash,E,config,decode,commit,route}=require('./core.cjs');
const part=+process.argv[2],jobs=+process.argv[3],meta=read('data/input_check.json');
const key=x=>hash(x).toString('hex');
assert.equal(key(fs.readFileSync('private/runs.json')),meta.population_sha256);
assert.equal(key(fs.readFileSync('plan.json')),'a0de4303796756c1488c89f63d534dba3bdf6f59c4fcf469867637b9f16e5c20');
const all=read('private/runs.json').cases;
(async()=>{
 await E.initPoseidon();
 const runs=[],checks=[];
 for(const c of all){
   if((c.id-1)%jobs!==part)continue;
   const a=config(c);
   for(const mode of ['ordinal','slots','labels','stable']){
     let previous=null,prev=null,aux=[null,null,null,null];
     for(const [v,[op,raw]]of c.stages.entries()){
       const u=layout(raw,previous,mode);
       const order=check(raw,u.rows);
       const rules=decode(JSON.stringify(u.rows));
       const edits=v?E.changedSlots(prev.rules,rules).length:0;
       checks.push([c.id,v,mode,edits,Number(!!u.relabel),key(JSON.stringify(order))]);
       if(mode==='ordinal'||mode==='stable'){
         const state=commit(a,rules,v,prev);
         const rs=['Freeze','Freeze-Replace','Lock','Hybrid-FL'].map((k,j)=>route(a,k,prev,state,aux[j]));
         aux=rs.map(r=>r.aux);
         assert.equal(aux[2].auxTree.root,aux[3].auxTree.root);
         if(v)runs.push([c.id,v,c.events[v-1],mode,edits,...rs.map(r=>r.type),...rs.map(r=>r.reason||'')]);
         prev=state;
       }else prev={rules};
       previous=u.rows;
     }
   }
 }
 fs.writeFileSync('private/census'+part+'.json',JSON.stringify({runs,checks}));
 console.log('part',part,'builders',runs.length,'states',checks.length);
})().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
