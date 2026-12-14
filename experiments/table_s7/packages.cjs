'use strict';
require('./threads.cjs');
const fs=require('fs'),path=require('path'),crypto=require('crypto'),assert=require('assert/strict');
const {spawnSync}=require('node:child_process');
const {plan,read,bytes,hex,P,C}=require('./inputs.cjs');
const snark=require(path.join(process.env.ZKFW_NODE_MODULES,'snarkjs'));
const profiles=read('profiles.json');
const field=n=>{n=BigInt(n);assert(n>=0n&&n<(1n<<256n));return Buffer.from(n.toString(16).padStart(64,'0'),'hex')};
const u64=v=>{const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(v));return b};
function compact({proof,relation,publicSignals,signed_snapshot:s}){
 const {pi_a:a,pi_b:b,pi_c:c}=proof;assert.equal(proof.protocol,'groth16');assert.equal(proof.curve,'bn128');
 assert.equal(a[2],'1');assert.deepEqual(b[2],['1','0']);assert.equal(c[2],'1');
 const id=Object.keys(C.LAYOUTS).indexOf(relation);assert(id>=0);
 const sig=Buffer.from(s.signature,'base64');assert.equal(sig.length,64);
 return Buffer.concat([Buffer.from([1,id]),...[...a.slice(0,2),...b[0],...b[1],...c.slice(0,2)].map(field),Buffer.from([publicSignals.length]),...publicSignals.map(field),
   u64(s.scope),u64(s.ver),field(s.cfg),field(s.policy),sig]);
}
const message=s=>bytes(['zkfw-m4/snapshot/v1',s.scope,s.ver,s.cfg,s.policy]);
function vkFile(d){return path.join(d,'vk.json')}
function makeProof(x,d,c){
 const wasm=fs.readFileSync(path.join(d,c+'_js',c+'.wasm'));
 return (async()=>{
  const tmp=path.resolve(d,'input.wtns'),w={type:'mem'};await snark.wtns.calculate(x,wasm,w);
  fs.writeFileSync(tmp,w.data);
  try{
   const z=spawnSync(path.resolve('prove.exe'),[path.resolve(d,'bench.zkey'),path.resolve(d,c+'.r1cs')],{input:tmp+'\n',windowsHide:true,encoding:'utf8',timeout:180000});
   assert.equal(z.status,0,z.stderr||String(z.error));const [header,proof]=z.stdout.trim().split(/\r?\n/).map(s=>JSON.parse(s));assert(header.ready);assert.equal(header.p,proof.publicSignals.length);return proof;
  }finally{if(fs.existsSync(tmp))fs.unlinkSync(tmp)}
 })();
}
async function run(){
 const test=process.argv.includes('--check');
 const key=crypto.generateKeyPairSync('ed25519');
 const pub=key.publicKey.export({format:'pem',type:'spki'});
 const keys=new Set(),counts=[];
 const sizes=process.argv.slice(2).filter(x=>/^\d+$/.test(x)).map(Number);
 for(const n of sizes.length?sizes:[16,64,256]){
  const batch=await plan(n);
  for(const {N,mode,circuit:c} of profiles.filter(g=>g.N===n)){
   const d=path.join('build',c),out=path.join('proofs',c),x=batch[mode];assert(x);
   const vk=read(test?vkFile(out):vkFile(d));
   const vkSha=hex(bytes(vk));assert(!keys.has(vkSha));keys.add(vkSha);
   assert(vk.IC.every(a=>a[2]==='1'));assert.equal(new Set(vk.IC.slice(1).map(a=>a[0])).size,vk.nPublic);
   const step=path.join(out,'step_0.json'),bin=path.join(out,'package.bin');
   const snapshot={scope:String(x.scope_id),ver:String(x.ver??x.new_ver),cfg:String(x.cfg_root??x.new_cfg_root),policy:String(x.policy_hash)};
   if(!test){
    if(!fs.existsSync(path.join(d,'ready.json')))throw new Error(c+' setup incomplete');
    assert.equal(hex(fs.readFileSync(vkFile(d))),read(path.join(d,'ready.json')).sha256['vk.json']);
    if(!fs.existsSync(step)){
     const {proof,publicSignals}=await makeProof(x,d,c);
     P.checkSignalsV2(mode,publicSignals,x);
     const signature=crypto.sign(null,message(snapshot),key.privateKey).toString('base64');
     const item={relation:mode,proof,publicSignals,signed_snapshot:{...snapshot,signature}};
     fs.mkdirSync(out,{recursive:true});fs.copyFileSync(vkFile(d),vkFile(out));fs.writeFileSync(path.join(out,'signer.pem'),pub);
     fs.copyFileSync(path.join(d,'ready.json'),path.join(out,'metadata.json'));
     fs.writeFileSync(bin,compact(item));fs.writeFileSync(step,bytes(item));
    }
   }
   const item=read(step),{proof,publicSignals,signed_snapshot:s}=item;
   assert.equal(item.relation,mode);assert.equal(hex(bytes(read(vkFile(out)))),vkSha);
   assert.equal(hex(fs.readFileSync(vkFile(out))),read(path.join(out,'metadata.json')).sha256['vk.json']);
   assert.deepEqual(fs.readFileSync(step),bytes(item));assert.deepEqual(fs.readFileSync(bin),compact(item));
   const {signature,...vals}=s;assert.deepEqual(vals,snapshot);P.checkSignalsV2(mode,publicSignals,x);
   assert(crypto.verify(null,message(s),fs.readFileSync(path.join(out,'signer.pem')),Buffer.from(signature,'base64')));
   assert(await snark.groth16.verify(vk,publicSignals,proof));
   for(let j=0;j<publicSignals.length;j++){
    let alt=publicSignals.slice();alt[j]=String(BigInt(alt[j])+1n);assert.equal(await snark.groth16.verify(vk,alt,proof),false,c+' signal '+j);
   }
   const row={N,mode,circuit:c,signals:publicSignals.length,binary:compact(item).length,json:bytes(item).length,
    vkSha,packageSha:hex(bytes(item)),signed:true,verified:true,modificationsRejected:publicSignals.length};
   counts.push(row);console.log(c,row.binary,row.json,'verified',row.signals);
  }
 }
 if(counts.length===16){
  assert.equal(keys.size,16);
  fs.writeFileSync('sizes.json',JSON.stringify(counts,null,2));
  console.log('Verified',counts.length,'proofs and signatures. Individual public signal changes rejected',counts.reduce((a,b)=>a+b.signals,0));
 }
}
run().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
