'use strict';
// Run once per size. Use independent, local, single-party benchmark keys only.
// Initialization and warm-ups are fresh proofs. They are not measured updates.
const os=require('os'),cores=os.cpus().slice(0,4); os.cpus=()=>cores;os.availableParallelism=()=>cores.length;
const {read,write,modes,sha,P}=require('./plan.cjs');
const {spawn}=require('child_process'),readline=require('readline'),fs=require('fs'),assert=require('assert/strict'),path=require('path');
const snark=require(path.join(process.env.ZKFW_NODE_MODULES,'snarkjs'));
const N=Number(process.env.N),cases=read('plan_'+N+'.json').log;
const env=process.env,exe=env.ACL_PROVE,now=()=>performance.now(),date=()=>new Date().toISOString();
const children=new Set();
function equalOrWrite(f,x){if(fs.existsSync(f))assert.deepEqual(read(f),x);else write(f,x)}
async function open(k) {
 const job=k+'_'+N+(['freeze','lock'].includes(k)?'_28':''),mode=modes[k];
 const dir=path.join(k==='ckpt'?env.ACL_CKPT:['pure','lock','freeze'].includes(k)?env.ACL_CAP:(N===1024&&env.ACL_CERT1024?env.ACL_CERT1024:(env.ACL_CERT256||process.cwd())),'build',job);
 const meta=read(path.join(dir,'compiled.json')),cfg=read(path.join(dir,'benchvk.json'));
 assert.equal(cfg.IC.length,meta.public+1);assert(cfg.IC.every(q=>BigInt(q[2])!==0n));
 assert.equal(meta.N,N);assert.equal(meta.job,job);
 const target='proofs/'+k+'_'+N;
 fs.mkdirSync(target,{recursive:true});equalOrWrite(target+'/vk.json',cfg);
 const key=path.join(dir,'bench.zkey'),r1cs=path.join(dir,meta.name+'.r1cs');
 const wasm=fs.readFileSync(path.join(dir,meta.name+'_js',meta.name+'.wasm'));
 const proc=spawn(exe,[key,r1cs],{stdio:['pipe','pipe','inherit'],windowsHide:true});
 children.add(proc);
 const closed=new Promise((res)=>proc.on('close',code=>{children.delete(proc);res(code)}));
 const lines=readline.createInterface({input:proc.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 async function next(){
  const r=await lines.next(); if(r.done)throw Error(job+' exited prematurely');
  return JSON.parse(r.value);
 }
 const ready=await next(); assert(ready.ready&&ready.d===2**meta.power&&ready.n===meta.wires&&ready.p===meta.public);
 assert.equal(ready.workers,Number(env.GOMAXPROCS));
 const identity={...meta,mode,node:process.version,workers:ready.workers,wasm_sha256:sha(wasm),key_bytes:fs.statSync(key).size};
 equalOrWrite(target+'/meta.json',identity);
 console.log(date(),'READY',job,'load_ms',Math.round(ready.load_ms));
 async function prove(c,v,r,order){
  const tag=N+'_'+c.id+'_'+k,digest=c.digests[k],out=target+'/step_'+c.id+'_'+r+'.json';
  const b=fs.readFileSync('inputs/'+tag+'.json');
  assert.equal(sha(b),digest); const x=JSON.parse(b);
  if(fs.existsSync(out)){
   const prior=read(out);
   assert.equal(prior.digest,digest);assert(await snark.groth16.verify(cfg,prior.publicSignals,prior.proof));
   P.checkSignalsV2(mode,prior.publicSignals,x);console.log('KEEP',out);return;
  }
  const witness=path.resolve('witness_'+N+'.wtns'),w={type:'mem'};
  const t0=now(); await snark.wtns.calculate(x,wasm,w); const witness_ms=now()-t0;
  fs.writeFileSync(witness,w.data);proc.stdin.write(witness+'\n');
  const z=await next();
  const t1=now();const good=await snark.groth16.verify(cfg,z.publicSignals,z.proof);
  P.checkSignalsV2(mode,z.publicSignals,x);const verify_ms=now()-t1;
  assert(good);assert.equal(z.constraints,meta.constraints);
  const crypto_ms=witness_ms+z.prove_ms+verify_ms;
  if(r===0)for(let i=0;i<z.publicSignals.length;i++){
   const tamper=z.publicSignals.slice();tamper[i]=String(BigInt(tamper[i])+1n);assert.equal(await snark.groth16.verify(cfg,tamper,z.proof),false,'unbound '+job+' '+i);
  }
  const phase=r===0?'warmup':v===0?'init':'update';
  write(out,{id:c.id,N,k,mode,ver:v,trial:r,order,phase,digest,witness_ms,...z,verify_ms,crypto_ms,time:date()});
  console.log(date(),c.id,k,phase,r,crypto_ms.toFixed(3));
  fs.unlinkSync(witness);
 }
 async function close(){proc.stdin.end();assert.equal(await closed,0)}
 return {prove,close};
}
async function run(){
 const svc={};
 for(const k of ['pure','ckpt','freeze','fc','lock','lc','replace'])svc[k]=await open(k);
 for(const k of ['pure','ckpt'])await svc[k].prove(cases[0],0,0,0);
 for(const k of ['freeze','lock','fc','lc','replace']){const c=cases.find(q=>q.digests[k]);await svc[k].prove(c,c.v,0,0)}
 for(let r=1;r<=3;r++)for(const arm of r%2?['U','E']:['E','U'])for(const c of cases.filter(x=>x.id[0]===arm)){
   const group=Object.keys(c.digests);
   for(let j=0;j<group.length;j++){
     const k=group[(j+r-1)%group.length];await svc[k].prove(c,c.v,r,j+1);
   }
 }
 for(const k of Object.keys(svc))await svc[k].close();
 console.log('ALL DONE',date());
}
run().then(()=>process.exit(0)).catch(err=>{console.error(err);for(const p of children)p.kill();process.exit(1)});


