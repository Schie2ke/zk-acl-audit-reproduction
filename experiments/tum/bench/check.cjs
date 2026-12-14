'use strict';
// Recreate all private inputs and public signal bindings, independently of the timings.
const os=require('os'),cores=os.cpus().slice(0,4);os.cpus=()=>cores;os.availableParallelism=()=>cores.length;
const fs=require('fs'),path=require('path'),crypto=require('crypto'),assert=require('assert/strict');
const {generate,read,sha,modes,P}=require('./plan.cjs');
const snark=require(path.join(process.env.ZKFW_NODE_MODULES,'snarkjs'));
async function main(){
 const es=await generate(process.argv[2]||'../bench_cases.json');
 assert.deepEqual(es.map(x=>x.meta),read('plan.json'));
 let checked=0,negativeAnchor=0,signature=0;
 const unique=new Set();
 for(const {meta:c,inputs} of es){
  const pk=crypto.createPublicKey(c.pub),roots={};
  for(const [key,x] of Object.entries(inputs)){
   const k=key.slice(0,-1),v=Number(key.slice(-1)),mode=modes[k];
   const inFile='inputs/'+c.tag+'_'+key+'.json';
   if(fs.existsSync(inFile))assert.equal(sha(fs.readFileSync(inFile)),c.digests[key]);
   const dir='proofs/'+k+'_'+c.N+'/',meta=read(dir+'meta.json'),vk=read(dir+'vk.json');
   assert.equal(meta.mode,mode);assert.equal(meta.N,c.N);
   const anchor=v===0?null:roots[k==='lock'?'ckpt':'pure'],snapshot=c.snapshots[v];
   const envelope={publicKey:pk,snapshot,expectedScope:c.scopeId,expectedPolicy:c.policy,name:meta.name,whitelist:new Map([[meta.name,mode]]),
     mode,input:x,anchor,nowUnixS:snapshot.ts_unix_s+1};
   for(let r=0;r<=(v===0?0:3);r++){
    const z=read(dir+'step_'+c.tag+'_'+v+'_'+r+'.json');
    assert.equal(z.id,c.id);assert.equal(z.mode,mode);assert.equal(z.trial,r);assert.equal(z.ver,v);assert.equal(z.digest,c.digests[key]);
    assert.equal(z.constraints,meta.constraints);assert.equal(z.k,k);assert.equal(z.N,c.N);
    assert.equal(z.phase,v===0?'init':r===0?'warmup':'update');
    assert.equal(z.order,v===0?0:(['pure','freeze','lock'].indexOf(k)+3-Math.max(0,r-1))%3+1);
    assert.equal(z.crypto_ms,z.witness_ms+z.prove_ms+z.verify_ms);
    const token=sha(JSON.stringify(z.proof));assert(!unique.has(token));unique.add(token);
    P.checkEnvelopeV2(envelope);P.checkSignalsV2(mode,z.publicSignals,x);
    assert(await snark.groth16.verify(vk,z.publicSignals,z.proof));
    const next=P.advanceAnchorV2(anchor,mode,snapshot,x);
    assert.equal(next.ver,String(v));assert.equal(next.cfg,snapshot.cfg);
    assert.equal(next.aux,['ckpt','lock'].includes(k)?c.aux:undefined);
    if(!v)roots[k]=next;
    checked++;
    const bad={...snapshot,cfg:String(BigInt(snapshot.cfg)^1n)};
    assert.throws(()=>P.checkEnvelopeV2({...envelope,snapshot:bad}),/INVALID_CP_SIGNATURE/);signature++;
    if(v&&k!=='pure'){
     assert.throws(()=>P.checkEnvelopeV2({...envelope,anchor:{...anchor,cfg:'0'}}),/ANCHOR_MISMATCH/);negativeAnchor++;
    }
   }
  }
  console.log('Checked signed roots, linkage and fresh Groth16 proofs',c.id,c.N);
 }
 const n=fs.readdirSync('proofs').flatMap(d=>fs.readdirSync('proofs/'+d).filter(f=>f.startsWith('step_'))).length;
 assert.equal(n,es.length*14);assert.equal(checked,n);assert.equal(negativeAnchor,es.length*8);assert.equal(signature,n);
 console.log(JSON.stringify({cases:es.length,individually_reverified:checked,initializations:es.length*2,warmups:es.length*3,measurements:es.length*9,
  modified_signature_payload_rejected:signature,invalid_anchor_rejected:negativeAnchor}));
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
