'use strict';
const os=require('os'),cores=os.cpus().slice(0,4);os.cpus=()=>cores;os.availableParallelism=()=>cores.length;
const fs=require('fs'),path=require('path'),crypto=require('crypto'),assert=require('assert/strict');
const {generate,read,sha,modes,P}=require('../plan.cjs');
const snark=require(path.join(process.env.ZKFW_NODE_MODULES,'snarkjs'));
async function main(){
 const es=await generate(process.argv[2]||'../../bench_cases.json');
 assert.deepEqual(es.map(x=>x.meta),read('../plan.json'));
 let checked=0,signature=0;const unique=new Set();
 if(fs.existsSync('../proofs'))for(const dir of fs.readdirSync('../proofs')){
  for(const f of fs.readdirSync('../proofs/'+dir).filter(f=>f.startsWith('step_'))){
   const z=read('../proofs/'+dir+'/'+f);unique.add(sha(JSON.stringify(z.proof)));
  }
 }
 const otherCount=unique.size;
 for(const {meta:c,inputs} of es){
  const k='pure',mode=modes[k],key='pure0',x=inputs[key];
  assert.equal(sha(fs.readFileSync('../inputs/'+c.tag+'_'+key+'.json')),c.digests[key]);
  const dir='proofs/'+k+'_'+c.N+'/',meta=read(dir+'meta.json'),vk=read(dir+'vk.json');
  assert.equal(meta.mode,mode);assert.equal(meta.N,c.N);
  const snapshot=c.snapshots[0],publicKey=crypto.createPublicKey(c.pub);
  const envelope={publicKey,snapshot,expectedScope:c.scopeId,expectedPolicy:c.policy,name:meta.name,whitelist:new Map([[meta.name,mode]]),
     mode,input:x,anchor:null,nowUnixS:snapshot.ts_unix_s+1};
  for(let r=0;r<=3;r++){
    const z=read(dir+'step_'+c.tag+'_0_'+r+'.json');
    assert.equal(z.id,c.id);assert.equal(z.mode,mode);assert.equal(z.trial,r);assert.equal(z.ver,0);assert.equal(z.digest,c.digests[key]);
    assert.equal(z.constraints,meta.constraints);assert.equal(z.k,k);assert.equal(z.N,c.N);
    assert.equal(z.phase,r===0?'warmup':'static');assert.equal(z.crypto_ms,z.witness_ms+z.prove_ms+z.verify_ms);
    const token=sha(JSON.stringify(z.proof));assert(!unique.has(token));unique.add(token);
    P.checkEnvelopeV2(envelope);P.checkSignalsV2(mode,z.publicSignals,x);
    assert(await snark.groth16.verify(vk,z.publicSignals,z.proof));
    const next=P.advanceAnchorV2(null,mode,snapshot,x);
    assert.equal(next.ver,'0');assert.equal(next.cfg,snapshot.cfg);assert.equal(next.aux,undefined);
    checked++;
    const bad={...snapshot,cfg:String(BigInt(snapshot.cfg)^1n)};
    assert.throws(()=>P.checkEnvelopeV2({...envelope,snapshot:bad}),/INVALID_CP_SIGNATURE/);signature++;
  }
  console.log('Checked static configuration and four fresh Groth16 proofs',c.id,c.N);
 }
 const n=fs.readdirSync('proofs').flatMap(d=>fs.readdirSync('proofs/'+d).filter(f=>f.startsWith('step_'))).length;
 assert.equal(n,es.length*4);assert.equal(checked,n);assert.equal(signature,n);
 console.log(JSON.stringify({cases:es.length,individually_reverified:checked,warmups:es.length,measurements:es.length*3,
  fresh_against_prior_distinct_proofs:otherCount,modified_signature_payload_rejected:signature}));
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
