'use strict';
const {fs,path,assert,read,hash,E,P,snark,data,modes,config,decode,commit,sign,route,verify}=require('./core.cjs');
const net=require('net'),{spawn}=require('child_process'),{once}=require('events'),readline=require('readline');
const tm=()=>performance.now(),now=()=>Math.floor(Date.now()/1000);
const withExport=process.argv.includes('--export');
const dest=process.argv[2]||'evidence',test=dest.startsWith('smoke');
const vks={},svc={},kids=[],methods=['Freeze','Freeze-Replace','Lock','Hybrid-FL'];
const writes=(f,o)=>fs.writeFileSync(f,JSON.stringify(o)+'\n');
async function boot(k){
 const d='build/'+k+'/',vk=read(d+'vk.json'),dir=dest+'/'+k;
 vks[k]=vk;fs.mkdirSync(dir,{recursive:true});writes(dir+'/vk.json',vk);
 const wasm=fs.readFileSync(d+k+'_js/'+k+'.wasm');
 const go=spawn(path.resolve('prove.exe'),[d+'bench.zkey',d+k+'.r1cs'],{stdio:['pipe','pipe','inherit'],windowsHide:true});
 kids.push(go);
 const lines=readline.createInterface({input:go.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 async function receive(){const l=await lines.next();assert(!l.done,k+' stopped');return JSON.parse(l.value)}
 const hello=await receive();assert(hello.ready);writes(dir+'/hello.json',hello);
 return {wasm,run:async w=>{const name=path.resolve('run_'+k+'.wtns');fs.writeFileSync(name,w.data);go.stdin.write(name+'\n');return await receive()}};
}
let count=0;
async function main(){
 await E.initPoseidon();
 if(fs.existsSync(dest))throw Error('Use an empty new output path');
 fs.mkdirSync(dest);
 for(const k of Object.keys(modes))svc[k]=await boot(k);
 const server=net.createServer();server.listen(0,'127.0.0.1');await once(server,'listening');
 const pending=once(server,'connection'),sender=net.createConnection(server.address().port,'127.0.0.1');
 const [receiver]=await pending;sender.setNoDelay(true);receiver.setNoDelay(true);
 const lines=readline.createInterface({input:receiver,crlfDelay:Infinity})[Symbol.asyncIterator]();
 let px,pl;
 if(withExport){
  px=spawn(process.env.PY_BIN||'python',['-u','export.py'],{stdio:['pipe','pipe','inherit'],windowsHide:true});kids.push(px);
  pl=readline.createInterface({input:px.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
  assert.equal((await pl.next()).value,'READY');
 }
 const warmed=new Set();
 async function run(c,j,rep,cap,seq,warm=false){
  const method=methods[j],a=config(c),runid=[c.id,rep,j,cap].join('_');
  let prev=null,aux=null,anchor=null;
  for(const [v,[op,raw]] of c.stages.entries()){
   a.kMax=op==="release"?cap:4;
   let payload=Buffer.from(JSON.stringify(raw)); const start=tm();
   if(withExport&&!warm){
    px.stdin.write(c.id+' '+v+'\n');const ans=await pl.next();assert(!ans.done);payload=Buffer.from(ans.value);
   }
   const t=tm();
   const rules=decode(payload),t1=tm();
   const s=commit(a,rules,v,prev),t2=tm();
   const shot=sign(a,s),t3=tm();
   if(op==='unsafe'){
    const failed=E.buildFullCircuitInput({...a,ver:v,rules:s.rules,cfgTree:s.cfgTree,cfgSalts:s.cfgSalts,rng:E.makeRng(32109+a.scopeId+s.ver),backend:['Lock','Hybrid-FL'].includes(method)?'ckpt_lookup':'pure_lookup'});
    const end=tm();
    assert(!failed.ok&&failed.reason==='NO_CERT_AT_DEPTH_B');
    assert.equal(anchor.ver,'0');assert.deepEqual(JSON.parse(payload),raw);
    fs.appendFileSync(dest+'/failure.jsonl',JSON.stringify({case:c.id,trial:rep,cap,seq,method,ver:v,op,prior_anchor:anchor,reason:failed.reason,snapshot:shot,export_ms:t-start,parse_ms:t1-t,commit_ms:t2-t1,sign_ms:t3-t2,prepare_failed_ms:end-t3,total_ms:end-start})+'\n');
    prev=s; continue;
   }
   const z=route(a,method,prev,s,aux,op==='recover'),{r}=z,x=r.input, type=(a.kMax===4||z.type==='pure'?z.type:z.type+a.kMax),t4=tm();
   if(op==='release')assert.equal(z.type,method==='Lock'?'lock':c.late===4?'replace':'pure');
   if(z.type!=='pure'&&z.type!=='ckpt')assert.equal(x.edit_active.length,a.kMax);
   const w={type:'mem'};await snark.wtns.calculate(x,svc[type].wasm,w);const t5=tm();
   const proof=await svc[type].run(w),t6=tm();
   const b=JSON.stringify({type,snapshot:shot,proof:proof.proof,publicSignals:proof.publicSignals})+'\n',t7=tm();
   sender.write(b);const pack=await lines.next();assert(!pack.done);const t8=tm();
   const q=JSON.parse(pack.value),t9=tm(),clock=now();
   const next=await verify(a,anchor,q,vks,clock),t10=tm();
   if(withExport)assert.deepEqual(JSON.parse(payload),raw);
   if(op==='recover')assert.equal(anchor.ver,'0');
   assert.equal(pack.value+'\n',b);
   P.checkSignalsV2(modes[type],proof.publicSignals,x);assert.equal(next.cfg,String(s.cfgTree.root));
   if(z.aux)assert.equal(String(z.aux.auxTree.root),next.aux);
   if(!warm){
    const name='step_'+runid+'_'+v;
    const row={case:c.id,trial:rep,cap,seq,method,order:j,ver:v,op,type,predecessor:prev?String(prev.cfgTree.root):'',cfg:next.cfg,clock,changed:v?E.changedSlots(prev.rules,rules).length:0,
     bytes:Buffer.byteLength(b),input_bytes:payload.length,export_ms:t-start,parse_ms:t1-t,commit_ms:t2-t1,sign_ms:t3-t2,prep_ms:t4-t3,witness_ms:t5-t4,prover_wall_ms:t6-t5,proof_ms:proof.prove_ms,r1cs_ms:proof.r1cs_ms,encode_ms:t7-t6,tcp_ms:t8-t7,decode_ms:t9-t8,verify_ms:t10-t9,total_ms:t10-start,constraints:proof.constraints};
    writes(dest+'/'+type+'/'+name+'.json',{...q,trial:rep,cap,seq,method,case:c.id,ver:v,clock,digest:hash(JSON.stringify(x)).toString('hex')});
    fs.appendFileSync(dest+'/raw.jsonl',JSON.stringify(row)+'\n');count++;
   }else warmed.add(type);
   aux=z.aux;prev=s;anchor=next;
  }
 }
 const select=id=>data.cases.find(a=>a.id===id);

 // Warm the five standard circuits and the four smaller withdrawal circuits.
 for(const cap of [4,1,2]){
   const id=cap===4?35:(cap===1?33:34);
   for(const j of [1,2])await run(select(id),j,0,cap,0,true);
 }
 assert.equal(warmed.size,9);
 const cases=data.cases.filter(c=>c.count===4&&[0,4].includes(c.late));
 assert.equal(cases.length,12);
 const reps=test?1:10;
 const start=tm();let seq=0;
 for(let rep=1;rep<=reps;rep++){
  const shift=5*(rep-1)%12;
  const order=cases.slice(shift).concat(cases.slice(0,shift));
  for(const c of order){
   const caps=c.batch===4?[4]:[4,c.batch];
   if((c.id+rep)%2)caps.reverse();
   for(const cap of caps){
    const first=(Math.floor(c.id/3)+rep+(cap===4?0:1))%2;
    for(const j of [first+1,2-first])await run(c,j,rep,cap,++seq);
   }
   console.log(new Date().toISOString(),rep,c.id,'seq',seq,'steps',count,Math.round((tm()-start)/1000)+'s');
  }
 }
 sender.end();receiver.end();server.close();
 assert.equal(count,184*reps);assert.equal(seq,40*reps);
 console.log('OK',count);
}
main().then(()=>{for(let k of kids)k.stdin.end();process.exit(0)}).catch(e=>{console.error(e);for(let k of kids)k.stdin.end();process.exit(1)});
