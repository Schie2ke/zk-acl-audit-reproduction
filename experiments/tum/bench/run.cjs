'use strict';
// Run once per size. Use independent, local, single-party benchmark keys only.
// Initialization and warm-ups are fresh proofs. They are not measured updates.
const os=require('os'),cores=os.cpus().slice(0,4); os.cpus=()=>cores;os.availableParallelism=()=>cores.length;
const {read,write,modes,sha,P}=require('./plan.cjs');
const {spawn}=require('child_process'),readline=require('readline'),fs=require('fs'),assert=require('assert/strict'),path=require('path');
const snark=require(path.join(process.env.ZKFW_NODE_MODULES,'snarkjs'));
const N=Number(process.argv[2]),cases=read('plan.json').filter(x=>x.N===N);assert(cases.length);
const env=process.env,exe=env.ACL_PROVE,now=()=>performance.now(),date=()=>new Date().toISOString();
const rounds=['pure','freeze','lock'],children=new Set();
function equalOrWrite(f,x){if(fs.existsSync(f))assert.deepEqual(read(f),x);else write(f,x)}
async function open(k) {
 const job=k+'_'+N+(['freeze','lock'].includes(k)?'_28':''),mode=modes[k];
 const dir=path.join(k==='ckpt'?env.ACL_CKPT:env.ACL_CAP,'build',job);
 const meta=read(path.join(dir,'compiled.json')),cfg=read(path.join(dir,'benchvk.json'));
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
  const tag=k+v,digest=c.digests[tag],out=target+'/step_'+c.tag+'_'+v+'_'+r+'.json';
  const b=fs.readFileSync('inputs/'+c.tag+'_'+tag+'.json');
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
  const phase=v===0?'init':r===0?'warmup':'update';
  write(out,{id:c.id,N,k,mode,ver:v,trial:r,order,phase,digest,witness_ms,...z,verify_ms,crypto_ms,time:date()});
  console.log(date(),c.id,k,phase,r,crypto_ms.toFixed(3));
  fs.unlinkSync(witness);
 }
 async function close(){proc.stdin.end();assert.equal(await closed,0)}
 return {prove,close};
}
async function run(){
 const init=await open('ckpt');for(const c of cases)await init.prove(c,0,0,0);await init.close();
 const svc={};for(const k of rounds)svc[k]=await open(k);
 for(const c of cases)await svc.pure.prove(c,0,0,0);
 for(let r=0;r<=3;r++){
  const seq=r===2?[...cases].reverse():cases;
  for(const c of seq){
   for(let j=0;j<3;j++){
    const k=rounds[(j+Math.max(0,r-1))%3];
    await svc[k].prove(c,1,r,j+1);
   }
  }
 }
 for(const k of rounds)await svc[k].close();
 console.log('OK',N,cases.length,'cases',date());
}
run().then(()=>process.exit(0)).catch(err=>{console.error(err);for(const p of children)p.kill();process.exit(1)});
