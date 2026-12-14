'use strict';
const {fs,path,assert,read,hash,E,P,snark,data,modes,config,decode,commit,sign,route,verify}=require('./core.cjs');
const net=require('net'),{spawn}=require('child_process'),{once}=require('events'),readline=require('readline');
const tm=()=>performance.now(),now=()=>Math.floor(Date.now()/1000);
const dest=process.argv[2]||'evidence',test=dest.startsWith('smoke');
const vks={},svc={},kids=[];
const {layout,check}=require('./layout.cjs');
const {cases,byId,methods,variants,cfg,scheduled,total,expected}=require('./experiment.cjs');
const home=process.env.ACL_BUILD_ROOT||'.';
const writes=(f,o)=>fs.writeFileSync(f,JSON.stringify(o)+'\n');
async function boot(k){
 const d=path.resolve(home,'build')+'/'+k+'/',vk=read(d+'vk.json'),dir=dest+'/'+k;
 vks[k]=vk;fs.mkdirSync(dir,{recursive:true});writes(dir+'/vk.json',vk);
 const wasm=fs.readFileSync(d+k+'_js/'+k+'.wasm');
 const go=spawn(path.resolve(home,'prove.exe'),[d+'bench.zkey',d+k+'.r1cs'],{stdio:['pipe','pipe','inherit'],windowsHide:true});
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
 const warmed=new Set();
 async function run(c,j,rep,warm=false,position=0){
  const mode=variants[j],method=methods[j],a=cfg(c,j),runid=[c.id,rep,j].join('_');
  let prev=null,aux=null,anchor=null,prior=null;
  for(const [v,[op,raw]] of c.stages.entries()){
   let payload=Buffer.from(JSON.stringify(raw)); const start=tm();
   const src=JSON.parse(payload),mid=tm();
   const u=layout(src,prior,mode);prior=u.rows;
   const t=tm(),rules=decode(JSON.stringify(u.rows)),t1=tm();
   const s=commit(a,rules,v,prev),t2=tm();
   const shot=sign(a,s),t3=tm();
   const z=route(a,method,prev,s,aux,op==='recover'),{r,type}=z,x=r.input,t4=tm();
   assert.equal(type,expected(method,c,v));
   const w={type:'mem'};await snark.wtns.calculate(x,svc[type].wasm,w);const t5=tm();
   const proof=await svc[type].run(w),t6=tm();
   const b=JSON.stringify({type,snapshot:shot,proof:proof.proof,publicSignals:proof.publicSignals})+'\n',t7=tm();
   sender.write(b);const pack=await lines.next();assert(!pack.done);const t8=tm();
   const q=JSON.parse(pack.value),t9=tm(),clock=now();
   const next=await verify(a,anchor,q,vks,clock),t10=tm();
   check(raw,u.rows);
   assert.equal(pack.value+'\n',b);
   P.checkSignalsV2(modes[type],proof.publicSignals,x);assert.equal(next.cfg,String(s.cfgTree.root));
   if(z.aux)assert.equal(String(z.aux.auxTree.root),next.aux);
   if(!warm){
    const name='step_'+runid+'_'+v;
    const row={case:c.id,group:c.tag,trial:rep,method,mode,order:j,position,reason:z.reason||'',ver:v,op,type,predecessor:prev?String(prev.cfgTree.root):'',cfg:next.cfg,clock,changed:v?E.changedSlots(prev.rules,rules).length:0,
     bytes:Buffer.byteLength(b),input_bytes:payload.length,input_ms:mid-start,export_ms:t-mid,parse_ms:t1-t,commit_ms:t2-t1,sign_ms:t3-t2,prep_ms:t4-t3,witness_ms:t5-t4,prover_wall_ms:t6-t5,proof_ms:proof.prove_ms,r1cs_ms:proof.r1cs_ms,encode_ms:t7-t6,tcp_ms:t8-t7,decode_ms:t9-t8,verify_ms:t10-t9,total_ms:t10-start,constraints:proof.constraints};
    writes(dest+'/'+type+'/'+name+'.json',{...q,trial:rep,method,mode,case:c.id,ver:v,clock,digest:hash(JSON.stringify(x)).toString('hex')});
    fs.appendFileSync(dest+'/raw.jsonl',JSON.stringify(row)+'\n');count++;
   }else warmed.add(type);
   aux=z.aux;prev=s;anchor=next;
  }
 }

 // Full chains are the scheduling unit. Proof randomness is sampled anew for every step.
 // Warm each strategy on the same initial two changes plus an extra Lock transition.
 for (let j=0;j<5;j++){
  const c=cases[2]; await run({...c,stages:c.stages.slice(0,4)},j,0,true);
 }
 assert(['ckpt','pure','freeze','lock'].every(k=>warmed.has(k)));
 console.log('Warm',Array.from(warmed),new Date().toISOString());
 const start=tm();
 const plans=[];
 const n=test?1:3;
 for(let rep=1;rep<=n;rep++){
  const order=test?[byId[Number(process.argv[3]||cases[2].id)]]:cases.slice().sort((a,b)=>hash('ACL-stable-long-32-'+rep+'-'+a.id).compare(hash('ACL-stable-long-32-'+rep+'-'+b.id)));
  for(let i=0;i<order.length;i++){
   const c=order[i],rotation=(c.stratum-1+2*(rep-1))%5,dir=rep===2?-1:1;
   plans.push({rep,id:c.id,order:Array.from({length:5},(_,k)=>(rotation+dir*k+5)%5)});
  }
 }
 writes(dest+'/plan.json',plans);
 const offset=0;
 for(const p of plans.slice(offset)){
  const c=byId[p.id]; assert(c.id===p.id);
  for(let pos=0;pos<5;pos++){
    await run(c,p.order[pos],p.rep,false,pos+1);
    console.log(new Date().toISOString(),'rep',p.rep,'profile',c.stratum,methods[p.order[pos]],count,'elapsed',Math.round((tm()-start)/1000));
  }
  console.log(new Date().toISOString(),'rep',p.rep,'group',c.tag,'proofs',count,'s',Math.round((tm()-start)/1000));
 }
 sender.end();receiver.end();server.close();
 assert.equal(count,plans.reduce((v,p)=>v+byId[p.id].stages.length*5,0)); if(!test)assert.equal(count,scheduled);
 console.log('OK',count);
}
main().then(()=>{for(let k of kids)k.stdin.end();process.exit(0)}).catch(e=>{console.error(e);for(let k of kids)k.stdin.end();process.exit(1)});
