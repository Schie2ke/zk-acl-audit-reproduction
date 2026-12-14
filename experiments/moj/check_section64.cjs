'use strict';

// Verify the two independent batches cited in Section 6.4 from the bundled public records.
const { readFileSync } = require('node:fs');
const { verify, createPublicKey, createHash } = require('node:crypto');
const assert = require('node:assert/strict');
const path = require('node:path');
const { groth16 } = require('snarkjs');

const revision = 'e9d4147abc7677e86275fdbe91f8d7de20fcf142';
const payload = readFileSync(path.join(__dirname, 'section64.json'));
assert.equal(createHash('sha256').update(payload).digest('hex'),
  '855495fd3b4cc4635cd831f2daa90692903e2dc4e80d48ea571228bfbcb9d46b', 'Section 6.4 input digest');
const bundle = JSON.parse(payload);
assert.equal(bundle.revision, revision);
const m6 = 'm6_spectrum/';
const m9 = 'm9_protocol_v2/';
function read(name) {
  assert(Object.hasOwn(bundle.files, name), 'Missing archived input: ' + name);
  return bundle.files[name];
}
const keys = new Map();
const proofs = new Set();
const signatures = new Map();
const counts = { M6: { originals: 0, rejected: 0 }, M9B: { originals: 0, rejected: 0 } };

async function check(batch, relative, version, policy, prev) {
  const multi = batch === 'M9B';
  const p = read((multi ? m9 : m6) + relative);
  const s = p.snapshot;
  const fields = p.publicSignals;
  const message = multi
    ? ['zkfw/snapshot/v2', s.scope, s.ver, s.cfg, String(s.ts_unix_s), s.unprojected_allow_count]
    : ['zkfw-m6/snapshot/v1', s.scope, s.ver, s.cfg, s.policy];
  const key = createPublicKey(multi ? p.exporter_public_key_pem : p.snapshot_public_key_pem);
  const signature = multi ? s.signature_b64 : s.signature;
  assert.equal(key.asymmetricKeyType, 'ed25519');
  assert(verify(null, Buffer.from(JSON.stringify(message)), key, Buffer.from(signature, 'base64')), relative);
  if (multi) {
    assert.equal(s.schema, message[0]);
    assert.equal(s.unprojected_allow_count, 5);
    assert.equal(p.policy_hash, policy);
    const identity = [signature, p.exporter_public_key_pem];
    if (signatures.has(version)) assert.deepEqual(signatures.get(version), identity);
    signatures.set(version, identity);
  } else {
    assert.equal(s.policy, policy);
    assert.equal(p.scope_id, s.scope);
  }
  assert.equal(String(s.ver), String(version));
  if (prev) assert.equal(s.scope, prev.scope);
  const full = p.mode === 'pure_lookup' || p.mode === 'ckpt_lookup';
  const lock = p.mode === 'strong' || p.mode === 'ckpt_lookup';
  const expected = [s.scope];
  if (full) {
    expected.push(s.ver, s.cfg);
    if (lock) expected.push(fields[3]);
  } else {
    assert(['strong', 'light_freeze'].includes(p.mode));
    const a = multi ? p.prev_anchor : p.anchor;
    assert.equal(a.ver, prev.ver);
    assert.equal(a.cfg, prev.cfg);
    expected.push(a.ver, s.ver, a.cfg);
    if (lock) {
      assert.equal(a.aux, prev.aux);
      expected.push(a.aux);
    }
    expected.push(s.cfg);
  }
  expected.push(policy);
  assert.deepEqual(fields, expected.map(String), relative);
  if (!keys.has(p.circuit)) keys.set(p.circuit, read('build/' + p.circuit + '/verification_key.json'));
  const vk = keys.get(p.circuit);
  assert.equal(vk.nPublic, fields.length);
  assert(await groth16.verify(vk, fields, p.proof), relative);
  proofs.add(JSON.stringify(p.proof));
  counts[batch].originals++;
  for (let i = 0; i < fields.length; i++) {
    const changed = fields.slice();
    changed[i] = fields[i] === '0' ? '1' : '0';
    assert.equal(await groth16.verify(vk, changed, p.proof), false, relative + ' field ' + i);
    counts[batch].rejected++;
  }
  return { scope: s.scope, ver: s.ver, cfg: s.cfg, aux: lock && full ? fields[3] : prev?.aux };
}

const sum = rows => rows.reduce((t, row) => t + row.total_ms, 0);
const range = values => [Math.min(...values), Math.max(...values)].map(v => v.toFixed(2));
async function main() {
  const suites = Object.values(read(m6 + 'spectrum_replays.json').suites)
    .filter(s => s.suite_id.startsWith('moj_') && s.N === 16);
  const protocol = read(m9 + 'exp_b_multi_policy_retroactive.json');
  const rdp = protocol.policies.find(p => p.policy_id === 'P1_rdp_3389').policy_hash;
  assert.equal(suites.length, 4);
  assert.equal(new Set(protocol.policies.map(p => p.policy_hash)).size, 4);
  const timings = {};
  for (const method of ['pure_full', 'delta_freeze', 'delta_lock']) {
    const totals = [], ratios = [];
    for (const suite of suites) {
      const a = suite.archs[method];
      let prev;
      for (const [i, row] of [a.bootstrap, ...a.rows].entries()) {
        prev = await check('M6', row.proof_evidence_file, i, rdp, prev);
      }
      totals.push((a.bootstrap.total_ms + sum(a.rows)) / 1000);
      ratios.push(sum(suite.archs.pure_full.rows) / sum(a.rows));
    }
    timings[method] = { totalSeconds: range(totals), updateSpeedup: range(ratios) };
  }
  for (const policy of protocol.policies) {
    assert.equal(policy.steps.length, 3);
    let prev;
    for (const [i, row] of policy.steps.entries()) {
      prev = await check('M9B', row.proof_rel, i, policy.policy_hash, prev);
    }
  }
  assert.equal(signatures.size, 3);
  assert.equal(new Set(Array.from(signatures.values(), pair => pair[0])).size, 3);
  assert.equal(proofs.size, 57);
  assert.equal(counts.M6.originals, 45);
  assert.equal(counts.M9B.originals, 12);
  assert.equal(counts.M6.rejected, 239);
  assert.equal(counts.M9B.rejected, 64);
  timings.protocol = {
    commitAndSignMs: protocol.exporter_total_commit_and_sign_ms.toFixed(2),
    initializationSeconds: range(protocol.policies.map(p => p.steps[0].total_ms / 1000)),
    twoUpdatesSeconds: range(protocol.policies.map(p => sum(p.steps.slice(1)) / 1000))
  };
  console.log(JSON.stringify({ revision, counts, distinctProtocolSignatures: signatures.size, timings }, null, 2));
}

main().then(() => process.exit(0)).catch(err => { console.error(err); process.exit(1); });
