'use strict';
// Offline reconstruction only. Pairing verification is also done by the separate Go program.
const {assert,fs,read,hash,E,P,data,modes,config,decode,commit,route,fields,pub}=require('./core.cjs');
const dest=process.argv[2]||'evidence',smoke=dest.startsWith('smoke');
const {layout,check}=require('./layout.cjs');
const {cases,byId,methods,variants,cfg,scheduled,total,expected}=require('./experiment.cjs');
const whitelist=new Map(Object.entries(modes));
const put=(name,v)=>fs.writeFileSync(name,JSON.stringify(v,null,2)+'\n');
(async()=>{
 await E.initPoseidon();
 const meta=read('design_long.json');
 assert.equal(hash(fs.readFileSync('data/cases.json')).toString('hex'),meta.cases_sha256);
 const plan=read(dest+'/plan.json'),rows=fs.readFileSync(dest+'/raw.jsonl','utf8').trim().split(/\r?\n/).map(JSON.parse);
 assert.equal(plan.length,smoke?1:cases.length*3);
 assert.equal(rows.length,plan.reduce((v,p)=>v+byId[p.id].stages.length*5,0));
 const seen=new Set(),uniqueProof=new Set(),snapshots=new Map(),chains=new Set(),cached=new Map();
 let offset=0,auxChecks=0,changedInputs=0;
 for(const p of plan){
  const c=byId[p.id];
  assert.equal(c.id,p.id);assert(c.stages.length>=2&&c.stages.length===33);
  assert(!seen.has(p.rep+'_'+p.id));seen.add(p.rep+'_'+p.id);
  assert.deepEqual(p.order.slice().sort(),[0,1,2,3,4]);
  // Salted Merkle replacements checked against independently rebuilt full trees.
  if(!cached.has(c.id)){
   const checks=[];
   for(const key of [0]){
   const a=cfg(c,key);
   let before=null,prior=null;
   const states=[];
   for(const [v,[op,payload]] of c.stages.entries()){
    const u=layout(payload,prior,variants[key]);check(payload,u.rows);prior=u.rows;
    const rules=decode(JSON.stringify(u.rows)),s=commit(a,rules,v,before);
    assert.equal(String(P.statelessRecomputeRoot(5,a.scopeId,s.rules,s.modVers,a.seed)),String(s.cfgTree.root));
    if(before)assert(E.changedSlots(before.rules,s.rules).length>0);
    states.push(s);before=s;
   }
   for(const j of [0,1,2,3,4]){
    const method=methods[j];
    let prev=null,aux=null;
    checks[j]=states.map((s,i)=>{
     const z=route(a,method,prev,s,aux);
     assert.equal(z.type,expected(method,c,i));
     if(z.type==='lock'){
      for(const k of E.changedSlots(prev.rules,s.rules))if(Number(aux.locks[k])){
       const l=prev.rules[k],r=s.rules[k];assert.equal(l.actionCode,1);assert.equal(r.actionCode,1);
       assert(r.prio<=l.prio && E.boxContains(r.box10,l.box10));
      }
      assert.equal(String(aux.auxTree.root),String(z.aux.auxTree.root));
     }
     const delta=prev?E.changedSlots(prev.rules,s.rules).length:0;prev=s;aux=z.aux;
     return {delta,type:z.type,reason:z.reason||'',root:String(s.cfgTree.root),lock:aux?String(aux.auxTree.root):null,
      expected:modes[z.type], digest:hash(JSON.stringify(z.r.input)).toString('hex'),
      signals:Object.fromEntries(Object.entries(z.r.input).filter(([k])=>['scope_id','ver','cfg_root','aux_root','prev_ver','new_ver','prev_cfg_root','prev_aux_root','new_cfg_root','new_aux_root','policy_hash'].includes(k)))};
    });
   }
   }
   cached.set(c.id,checks);
  }
  for(const [pos,j]of p.order.entries()){
   const method=methods[j],a=cfg(c,j);let anchor=null;
   for(let v=0;v<c.stages.length;v++){
    const row=rows[offset++],h=cached.get(c.id)[j][v];
    assert.equal(row.position,pos+1);assert.equal(row.order,j);assert.equal(row.mode,variants[j]);assert.equal(row.method,method);
    assert.equal(row.trial,p.rep);assert.equal(row.case,p.id);assert.equal(row.ver,v);
    assert.equal(row.type,h.type);assert.equal(row.op,c.stages[v][0]);assert.equal(row.reason,h.reason);
    assert.equal(row.cfg,h.root);assert.equal(row.changed,h.delta);assert.equal(row.predecessor,anchor?anchor.cfg:'');
    const filename=dest+'/'+h.type+'/step_'+[p.id,p.rep,j,v].join('_')+'.json';
    const q=read(filename);
    for(const k of ['clock','case','trial','method','mode','ver','type'])assert.equal(q[k],row[k]);
    assert.equal(q.digest,h.digest);assert.equal(q.snapshot.cfg,h.root);assert.equal(q.snapshot.unprojected_allow_count,0);
    const sig=hash(JSON.stringify(q.proof)).toString('hex');assert(!uniqueProof.has(sig));uniqueProof.add(sig);
    const x=fields(h.type,q.publicSignals);
    P.checkSignalsV2(h.expected,q.publicSignals,h.signals);
    P.checkEnvelopeV2({snapshot:q.snapshot,publicKey:pub,expectedScope:a.scopeId,expectedPolicy:a.policy,name:h.type,whitelist,mode:h.expected,input:x,anchor,nowUnixS:q.clock,projectionMode:'strict_fail_closed'});
    anchor=P.advanceAnchorV2(anchor,h.expected,q.snapshot,x);
    assert.equal(anchor.ver,String(v));assert.equal(anchor.cfg,h.root);assert.equal(anchor.aux||null,h.lock);
    if(h.type==='lock')auxChecks++;
    const tag=p.id+'.'+variants[j]+'.'+v;
    if(snapshots.has(tag))assert.equal(snapshots.get(tag),h.root);
    snapshots.set(tag,h.root);
    if(v)changedInputs++;
   }
   assert.equal(anchor.ver,String(c.stages.length-1));chains.add([p.rep,p.id,j].join('.'));
  }
 }
 assert.equal(chains.size,plan.length*5);assert.equal(snapshots.size,1*(smoke?byId[plan[0].id].stages.length:total));
 const res={steps:offset,distinct_proofs:uniqueProof.size,complete_chains:chains.size,unique_group_version_pairs:snapshots.size,changed_steps:changedInputs,locked_updates_checked:auxChecks,valid_envelopes:offset,policy_hash:config(data.cases[0]).policy};
 console.log(JSON.stringify(res));put(dest+'/anchor_checks.json',res);
})().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
