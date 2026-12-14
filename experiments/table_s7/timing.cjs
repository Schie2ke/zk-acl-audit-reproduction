'use strict';
const fs=require('fs'),assert=require('assert/strict'),crypto=require('crypto');
const {performance}=require('node:perf_hooks');
const {E,rulesOf,fixture,hex}=require('./inputs.cjs');
function stats(values){
  if (!values.length) return null;
  const s = [...values].sort((a, b) => a - b);
  const p = percentile => s[Math.max(0, Math.ceil(percentile * s.length) - 1)];
  return {
    n: s.length, mean: s.reduce((sum, value) => sum + value, 0) / s.length,
    p50: (s[Math.floor((s.length - 1) / 2)] + s[Math.floor(s.length / 2)]) / 2,
    p95: p(0.95), max: s[s.length - 1],
  };
}
const M={stats};
const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest();
const canonicalJson = value => Buffer.from(JSON.stringify(value),'utf8');
const domain = 'zkfw-m7/trusted-signer/v1';
const scope = 100;

// Independent of the certificate solver. Remove disjoint slabs that lie outside the cut.
function subtract(box, cut) {
  const hit = E.boxIntersect(box,cut);
  if (E.boxIsEmpty(hit)) return [box];
  const current = [...box], result = [];
  const restTcp = current[8] & (1^hit[8]), restUdp = current[9] & (1^hit[9]);
  if (restTcp || restUdp) result.push([...current.slice(0,8),restTcp,restUdp]);
  current[8]=hit[8]; current[9]=hit[9];
  for (let i=0; i<8; i+=2) {
    if (current[i]<hit[i]) {
      const piece=[...current]; piece[i+1]=hit[i]-1; result.push(piece); current[i]=hit[i];
    }
    if (current[i+1]>hit[i+1]) {
      const piece=[...current]; piece[i]=hit[i+1]+1; result.push(piece); current[i+1]=hit[i+1];
    }
  }
  return result;
}
function exactCheck(rules, policy) {
  const ordered = rules.map((rule,slot)=>({rule,slot})).filter(x=>x.rule.actionCode && !E.boxIsEmpty(x.rule.box10))
    .sort((a,b)=>a.rule.prio-b.rule.prio || a.slot-b.slot);
  for (const forb of policy) {
    let pending=[forb];
    for (const {rule} of ordered) {
      if (!pending.length) break;
      if (rule.action==='ALLOW') {
        if (pending.some(box=>!E.boxIsEmpty(E.boxIntersect(box,rule.box10)))) return false;
      } else {
        assert.equal(rule.action,'DENY');
        pending=pending.flatMap(box=>subtract(box,rule.box10));
      }
    }
  }
  return true;
}
function box9(box) { return [...box.slice(0,8), box[8] | (box[9]<<1)]; }
function boxBinary(box) {
  const bytes=Buffer.alloc(25);
  for (let i=0; i<4; i++) bytes.writeUInt32BE(box[i],i*4);
  for (let i=4; i<8; i++) bytes.writeUInt16BE(box[i],16+(i-4)*2);
  bytes[24]=box[8];
  return bytes;
}
function serializeACL(rules) {
  const rows=rules.map(rule=>({prio:rule.prio,action:rule.action,box:box9(rule.box10)}));
  const head=Buffer.alloc(3);
  head[0]=1; head.writeUInt16BE(rows.length,1);
  const items = rows.map(row=>{
    const prefix=Buffer.alloc(5);
    prefix.writeUInt32BE(row.prio,0); prefix[4]=E.ACTION_CODE[row.action];
    return Buffer.concat([prefix,boxBinary(row.box)]);
  });
  return { rows,binary:Buffer.concat([head,...items]),json:canonicalJson({version:1,rules:rows}) };
}
function u64(value) {
  const buf=Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(value)); return buf;
}
function field(value) {
  const n=BigInt(value); assert(n>=0n && n<(1n<<256n));
  return Buffer.from(n.toString(16).padStart(64,'0'),'hex');
}
function compactMsg(ver,cfg,policy,verdict) {
  return Buffer.concat([Buffer.from(domain+'\0'),u64(scope),u64(ver),cfg,policy,Buffer.from([Number(verdict)])]);
}
function measure(fixture,key) {
  const {rules,boxes}=fixture;
  const acl=serializeACL(rules);
  const canonicalPolicy=boxes.map(box9);
  const policyDigest=sha256(canonicalJson(canonicalPolicy));
  const sign_ms=[], verify_ms=[];
  const representations = {};
  let actualVerdict;
  for (let i=0;i<=50;i++) {
    const begin=performance.now();
    const verdict=exactCheck(rules,boxes), cfg=sha256(acl.binary);
    const message=compactMsg(i,cfg,policyDigest,verdict);
    const signature=crypto.sign(null,message,key.privateKey);
    const issued=performance.now();
    const verified=crypto.verify(null,message,key.publicKey,signature);
    const done=performance.now();
    assert(verified);
    assert.equal(verdict,fixture.oracle_verdict);
    if (i>0) {
      sign_ms.push(issued-begin); verify_ms.push(done-issued);
    }
    if (i===1) {
      const payload={domain,scope,ver:i,config_sha256:cfg.toString('hex'),
        policy_sha256:policyDigest.toString('hex'),verdict};
      const jsonSignature=crypto.sign(null,canonicalJson(payload),key.privateKey);
      assert(crypto.verify(null,canonicalJson(payload),key.publicKey,jsonSignature));
      Object.assign(representations,{
        acl:{binary_bytes:acl.binary.length,json_utf8_bytes:acl.json.length},
        trusted_signer:{binary_bytes:message.length+signature.length,
          json_utf8_bytes:canonicalJson({...payload,signature:jsonSignature.toString('base64')}).length},
      });
    }
    actualVerdict=verdict;
  }
  return { id:fixture.id,N:rules.length,Q:boxes.length,fixture_source:fixture.source,
    fixture_source_sha256:fixture.sha256, policy_sha256:policyDigest.toString('hex'),
    verdict:actualVerdict, warmups_excluded:1,samples:50,issuance_ms:M.stats(sign_ms),verification_ms:M.stats(verify_ms),
    raw_issuance_ms:sign_ms,raw_verification_ms:verify_ms,exact_oracle_cross_check:true,...representations };
}

const prepared=[16,64,256].map(N=>{
 const o=fixture[N];
 return {id:o.id,rules:rulesOf(o.states[0],N),boxes:o.boxes.map(E.box9to10),source:o.id,
  sha256:hex(Buffer.from(JSON.stringify(o))),oracle_verdict:o.oracle_verdict};
});
for(const f of prepared)assert(exactCheck(f.rules,f.boxes));
const key=crypto.generateKeyPairSync('ed25519');
const result=prepared.map(f=>measure(f,key));
fs.writeFileSync('signed_baseline.json',JSON.stringify(result,null,2));
for(const m of result)console.log(m.N,m.issuance_ms.p50,m.verification_ms.p50,m.acl.binary_bytes);
