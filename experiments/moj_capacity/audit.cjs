'use strict';
// Check signatures, deterministic test inputs, proof bindings and all anchor transitions.
const {assert,fs,read,hash,E,P,data,modes,config,decode,commit,route,fields,pub}=require('./core.cjs');
(async()=>{
 await E.initPoseidon();
 const rows=fs.readFileSync('evidence/raw.jsonl','utf8').trim().split(/\r?\n/).map(JSON.parse);
 assert.equal(rows.length,1840);
 const cases=new Map(data.cases.map(c=>[c.id,c]));
 const seen=new Set(), cache=new Map(), whitelist=new Map(Object.entries(modes));
 let anchor=null,cur,checked=0;
 for(const row of rows){
  const {case:id,trial,method,cap,seq,ver:v,op,type}=row;
  const c=cases.get(id),j=['Freeze','Freeze-Replace','Lock'].indexOf(method);
  assert.equal(c.stages[v][0],op);assert([1,2].includes(j));
  if(v===0){
   if(cur)assert.equal(anchor.ver,String(cur.stages.length-1));
   assert(!seen.has(seq));seen.add(seq);anchor=null;cur=c;
  }
  const prefix=[id,cap,method].join('.');
  if(!cache.has(prefix)){
   const a=config(c),path=[];let prev=null,aux=null;
   for(const [i,[op,rules]]of c.stages.entries()){
    a.kMax=op==='release'?cap:4;
    const s=commit(a,decode(JSON.stringify(rules)),i,prev);
    assert.equal(String(P.statelessRecomputeRoot(5,a.scopeId,s.rules,s.modVers,a.seed)),String(s.cfgTree.root));
    const z=route(a,method,prev,s,aux);
    const name=(a.kMax===4||z.type==='pure')?z.type:z.type+a.kMax;
    prev=s;aux=z.aux;
    path.push({name,root:String(s.cfgTree.root),aux:aux&&String(aux.auxTree.root),input:z.r.input,count:s.rules.filter(x=>x.action==='ALLOW'&&x.box10[8]&&x.box10[9]).length});
   }
   cache.set(prefix,path);
  }
  const h=cache.get(prefix)[v];
  assert.equal(h.name,type);assert.equal(h.root,row.cfg);
  const b=read('evidence/'+type+'/step_'+[id,trial,j,cap,v].join('_')+'.json');
  for(const k of ['clock','case','cap','trial','seq','method','ver','type'])assert.equal(b[k],row[k]);
  assert.equal(b.snapshot.cfg,h.root);assert.equal(b.snapshot.unprojected_allow_count,h.count);
  assert.equal(b.digest,hash(JSON.stringify(h.input)).toString('hex'));
  const mode=modes[type],x=fields(type,b.publicSignals),a=config(c);
  P.checkSignalsV2(mode,b.publicSignals,h.input);
  if(type.startsWith('replace'))assert(anchor&&!anchor.aux);
  P.checkEnvelopeV2({snapshot:b.snapshot,publicKey:pub,expectedScope:a.scopeId,expectedPolicy:a.policy,name:type,whitelist,mode,input:x,anchor,nowUnixS:b.clock,projectionMode:'authorized_ipv4_tcp_udp_projection'});
  anchor=P.advanceAnchorV2(anchor,mode,b.snapshot,x);
  assert.equal(anchor.cfg,h.root);
  if(h.aux)assert.equal(anchor.aux,h.aux);else assert(!anchor.aux);
  checked++;
 }
 assert.equal(anchor.ver,String(cur.stages.length-1));
 assert.equal(seen.size,400);
 console.log(checked,'steps and',seen.size,'complete anchor chains checked. Run the Go verifier for pairings.');
})().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
