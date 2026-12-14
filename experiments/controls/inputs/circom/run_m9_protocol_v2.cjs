'use strict';
// S15 and the seven protocol controls from Part A.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { performance } = require('node:perf_hooks');

const CIRCOM = __dirname;
const ROOT = path.dirname(CIRCOM);
const E = require('./fw_zk_engine.cjs');
const F = require('./fw_freeze_engine.cjs');
const M = require('./fw_m4_measure.cjs');
const P2 = require('./protocol_v2.cjs');

const OUT = path.join(CIRCOM, 'm9_protocol_v2');
const PROOF_DIR = path.join(OUT, 'proofs');
const BUILD_BASE = path.join(CIRCOM, 'build');
const BUILD_N128 = path.join(CIRCOM, 'build_n128');

const N16_CIRCUITS = {
  pure_full: 'fw_full_pure_lookup_N16_Q4_b0_K4',
  ckpt_full: 'fw_full_ckpt_lookup_N16_Q4_b0_K4',
  light_freeze: 'fw_delta_light_freeze_N16_Q4_k4',
  strong_light: 'fw_delta_light_strong_N16_Q4_k4',
};

const N128_CIRCUITS = {
  pure_full: 'fw_full_pure_lookup_N128_Q2_b2_K28',
  ckpt_full: 'fw_full_ckpt_lookup_N128_Q2_b2_K28',
  light_freeze: 'fw_delta_light_freeze_N128_Q2_k4',
  cert_freeze: 'fw_delta_cert_freeze_N128_Q2_k2_b2',
  strong_light: 'fw_delta_light_strong_N128_Q2_k4',
  cert_lock: 'fw_delta_cert_N128_Q2_k2_b2',
};

const cache = new Map();
function loadCircuit(baseDir, name) {
  const key = `${baseDir}|${name}`;
  if (cache.has(key)) return cache.get(key);
  const dir = path.join(baseDir, name);
  const wasm = fs.readFileSync(path.join(dir, name + '_js', name + '.wasm'));
  const zkeyBuf = fs.readFileSync(path.join(dir, name + '.zkey'));
  const vk = JSON.parse(fs.readFileSync(path.join(dir, 'verification_key.json'), 'utf8'));
  const obj = { name, wasm, zkey: { type: 'mem', data: zkeyBuf }, vk };
  cache.set(key, obj);
  return obj;
}

function makeNonRfc1918Policy(portLow, portHigh, protoMask) {
  // Exact 4 non-RFC1918 IPv4 complement ranges (Q = 4)
  return [
    [0, 167772159, 0, 4294967295, 0, 65535, portLow, portHigh, protoMask],
    [184549376, 2886729727, 0, 4294967295, 0, 65535, portLow, portHigh, protoMask],
    [2887778304, 3232235519, 0, 4294967295, 0, 65535, portLow, portHigh, protoMask],
    [3232301056, 4294967295, 0, 4294967295, 0, 65535, portLow, portHigh, protoMask],
  ].map(E.box9to10);
}

function countProtocolAllAllows(rawRules) {
  // In AWS NACL Terraform source (data.tf), protocol="-1" (all protocols: TCP/UDP/ICMP/GRE/ESP)
  // projects to box[8] === 3 (TCP|UDP) with full ports [0, 65535].
  const prios = rawRules
    .filter((r) => r.action === 'ALLOW' && r.box[8] === 3 && r.box[6] === 0 && r.box[7] === 65535)
    .map((r) => r.prio);
  return { count: prios.length, rule_prios: prios };
}

async function proveVerifyAndSave({
  proofId, baseDir, circuitName, mode, input, snapshot, exporterPubKey,
  exporterPubPem, expectedScope, expectedPolicy, whitelist, anchor, nowUnixS, maxAgeS,
  projectionMode = 'strict_fail_closed',
}) {
  const art = loadCircuit(baseDir, circuitName);
  const tEnv0 = performance.now();
  P2.checkEnvelopeV2({
    snapshot, publicKey: exporterPubKey, expectedScope, expectedPolicy,
    name: circuitName, whitelist, mode, input, anchor, nowUnixS, maxAgeS, projectionMode,
  });
  const envMs = performance.now() - tEnv0;

  const tProve0 = performance.now();
  const { proof, publicSignals } = await M.snarkjs.groth16.fullProve(input, art.wasm, art.zkey);
  const proveMs = performance.now() - tProve0;

  const tVer0 = performance.now();
  P2.checkSignalsV2(mode, publicSignals, input);
  const ok = await M.snarkjs.groth16.verify(art.vk, publicSignals, proof);
  const verMs = performance.now() - tVer0;
  assert.equal(ok, true, `Groth16 verification failed for ${proofId}`);

  const proofRel = `proofs/${proofId}.json`;
  const rec = {
    schema: 'zkfw_protocol_v2_proof/v1',
    proof_id: proofId,
    circuit: circuitName,
    circuit_dir: path.basename(baseDir),
    mode,
    projection_mode: projectionMode,
    scope: String(expectedScope),
    policy_hash: String(expectedPolicy),
    snapshot: {
      schema: snapshot.schema,
      scope: snapshot.scope,
      ver: snapshot.ver,
      cfg: snapshot.cfg,
      ts_unix_s: snapshot.ts_unix_s,
      unprojected_allow_count: snapshot.unprojected_allow_count,
      signature_b64: snapshot.signature.toString('base64'),
    },
    exporter_public_key_pem: exporterPubPem,
    prev_anchor: anchor ? { ...anchor } : null,
    publicSignals: publicSignals.map(String),
    proof,
  };
  fs.writeFileSync(path.join(OUT, proofRel), JSON.stringify(rec));

  return {
    proof_rel: proofRel,
    circuit: circuitName,
    mode,
    env_ms: envMs,
    prove_ms: proveMs,
    verify_ms: verMs,
    total_ms: envMs + proveMs + verMs,
  };
}

function expectThrows(fn, expectedSubstring, label) {
  let caught = null;
  try {
    fn();
  } catch (err) {
    caught = err.message || String(err);
  }
  assert(caught && caught.includes(expectedSubstring),
    `Expected ${label} to throw "${expectedSubstring}", got: ${caught}`);
  return { case: label, expected_error: expectedSubstring, actual_error: caught, rejected: true };
}

async function runPartA() {
  console.log('\n=== [Table S15] Protocol Recovery & Fail-Closed Security Matrix ===');
  const moj = JSON.parse(fs.readFileSync(path.join(ROOT, 'moj_pilot', 'moj_stageB_traces.json'), 'utf8'));
  const tr = moj.traces['laa-development/general-private/ingress'];
  const d = 4; // N = 16
  const Q = 4;
  const scopeId = 200;
  const policyBoxes10 = tr.forbidden_boxes.map(E.box9to10);
  const policyHashStr = E.policyHash(policyBoxes10).toString();

  const keys = crypto.generateKeyPairSync('ed25519');
  const pubPem = keys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const masterPrfKey = crypto.createHash('sha256').update('zkfw-m9-partA-master-prf-key-v2').digest();
  const auxCsprng = P2.makeCsprng252();

  const whitelist = new Map([
    [N16_CIRCUITS.pure_full, 'pure_lookup'],
    [N16_CIRCUITS.ckpt_full, 'ckpt_lookup'],
    [N16_CIRCUITS.light_freeze, 'light_freeze'],
    [N16_CIRCUITS.strong_light, 'strong'],
  ]);

  // Build 4-version real UK MoJ sequence with PR #6919 unsafe commit injected at ver=1:
  //   ver=0: dcc438def (safe baseline, rule 5000 = DENY 3389)
  //   ver=1: PR #6919 c45212d8d misconfiguration (rule 5000 = ALLOW 3389) -> UNSAFE, REJECTED
  //   ver=2: 6dffdb7a4 (real next safe commit, rule 5000 = DENY 3389 + adds rule 2200) -> FULL RECOVERY (ver=2 > 0)
  //   ver=3: cda4c21fb (real next safe commit) -> INCREMENTAL RESUMES (prev=2 -> new=3)
  const r0 = tr.init_snapshot.rules.map(E.parseRuleObj);
  const r1Raw = JSON.parse(JSON.stringify(tr.init_snapshot.rules));
  assert.equal(r1Raw[9].prio, 5000);
  assert.equal(r1Raw[9].action, 'DENY');
  r1Raw[9].action = 'ALLOW'; // Exact PR #6919 c45212d8d misconfiguration
  const r1 = r1Raw.map(E.parseRuleObj);
  const r2 = tr.steps[0].rules.map(E.parseRuleObj);
  const r3 = tr.steps[1].rules.map(E.parseRuleObj);

  const t0 = 1714563000; // 2024-05-01T11:30:00Z
  const seqRaw = [
    { ver: 0, label: 'dcc438def_safe_init', sha: tr.init_snapshot.sha, rawRules: tr.init_snapshot.rules, rules: r0, ts: t0 },
    { ver: 1, label: 'pr6919_c45212d8d_unsafe_allow3389', sha: 'c45212d8d_pr6919', rawRules: r1Raw, rules: r1, ts: t0 + 60 },
    { ver: 2, label: '6dffdb7a4_safe_recovery', sha: tr.steps[0].sha, rawRules: tr.steps[0].rules, rules: r2, ts: t0 + 1127 },
    { ver: 3, label: 'cda4c21fb_safe_incremental', sha: tr.steps[1].sha, rawRules: tr.steps[1].rules, rules: r3, ts: t0 + 1800 },
  ];

  // Policy-agnostic Exporter derives PRF salts and signs ALL 4 snapshots with HONEST source u_v
  // (counting the 5 real AWS NACL protocol=-1 ALLOW rules: 1000, 2010, 4000, 4100, 4200)!
  const states = [];
  let prevSt = null;
  for (const item of seqRaw) {
    const uvInfo = countProtocolAllAllows(item.rawRules);
    assert.equal(uvInfo.count, 5, `Expected 5 protocol=-1 ALLOW rules in MoJ ${item.label}, got ${uvInfo.count}`);
    const st = P2.buildStateWithPrf(d, scopeId, item.ver, item.rules, masterPrfKey, prevSt);
    // Verify stateless restart reproduces identical R_cfg with zero per-slot secret DB
    const recomputed = P2.statelessRecomputeRoot(d, scopeId, item.rules, st.modVers, masterPrfKey);
    assert.equal(recomputed.toString(), st.cfgTree.root.toString(), 'Stateless PRF root mismatch');
    const snap = P2.signSnapshotV2(keys.privateKey, {
      scope: scopeId, ver: item.ver, cfg: st.cfgTree.root.toString(),
      ts_unix_s: item.ts, unprojected_allow_count: uvInfo.count,
    });
    const entry = { ...item, ...st, uvInfo, snapshot: snap };
    states.push(entry);
    prevSt = entry;
  }

  const proofs = [];
  const PROJ_MODE = 'authorized_ipv4_tcp_udp_projection';

  // 1. Bootstrap ver=0 (Freeze uses FULL-PURE; Lock uses FULL-CKPT) under pre-registered projection mode
  const f0 = E.buildFullCircuitInput({
    d, Q, b: 0, K_cov: 4, scopeId, ver: 0, policyBoxes10,
    rules: states[0].rules, cfgTree: states[0].cfgTree, cfgSalts: states[0].cfgSalts,
    rng: auxCsprng, backend: 'pure_lookup',
  });
  assert.equal(f0.ok, true);
  const pA0Freeze = await proveVerifyAndSave({
    proofId: 'partA_v0_freeze_full', baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.pure_full,
    mode: 'pure_lookup', input: f0.input, snapshot: states[0].snapshot,
    exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
    expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: null,
    nowUnixS: states[0].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  });
  proofs.push(pA0Freeze);
  let anchorFreeze = { ver: '0', cfg: states[0].cfgTree.root.toString(), ts_unix_s: states[0].ts };

  const l0 = E.buildFullCircuitInput({
    d, Q, b: 0, K_cov: 4, scopeId, ver: 0, policyBoxes10,
    rules: states[0].rules, cfgTree: states[0].cfgTree, cfgSalts: states[0].cfgSalts,
    rng: auxCsprng, backend: 'ckpt_lookup',
  });
  assert.equal(l0.ok, true);
  const pA0Lock = await proveVerifyAndSave({
    proofId: 'partA_v0_lock_full', baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.ckpt_full,
    mode: 'ckpt_lookup', input: l0.input, snapshot: states[0].snapshot,
    exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
    expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: null,
    nowUnixS: states[0].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  });
  proofs.push(pA0Lock);
  let anchorLock = {
    ver: '0', cfg: states[0].cfgTree.root.toString(),
    aux: l0.auxTree.root.toString(), ts_unix_s: states[0].ts,
  };

  // 2. ver=1 (PR #6919 misconfiguration: rule 5000 = ALLOW 3389) -> MUST fail compliance; anchor stays at ver=0
  const f1Unsafe = E.buildFullCircuitInput({
    d, Q, b: 0, K_cov: 4, scopeId, ver: 1, policyBoxes10,
    rules: states[1].rules, cfgTree: states[1].cfgTree, cfgSalts: states[1].cfgSalts,
    rng: auxCsprng, backend: 'pure_lookup',
  });
  assert.equal(f1Unsafe.ok, false, 'Unsafe PR #6919 snapshot MUST fail proving');

  // 3. ver=2 (6dffdb7a4 safe fix): verify legacy v1 DEADLOCKS with VERSION_DISCONTINUITY,
  //    while protocol_v2 recovers cleanly via FULL-PURE & FULL-CKPT!
  const f2 = E.buildFullCircuitInput({
    d, Q, b: 0, K_cov: 4, scopeId, ver: 2, policyBoxes10,
    rules: states[2].rules, cfgTree: states[2].cfgTree, cfgSalts: states[2].cfgSalts,
    rng: auxCsprng, backend: 'pure_lookup',
  });
  assert.equal(f2.ok, true);
  const legacySnapV2 = M.signSnapshot(keys.privateKey, {
    scope: String(scopeId), ver: '2', cfg: states[2].cfgTree.root.toString(), policy: policyHashStr,
  });
  const legacyDeadlockRepro = expectThrows(() => M.checkEnvelope({
    snapshot: legacySnapV2, publicKey: keys.publicKey,
    expectedScope: String(scopeId), expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: f2.input, anchor: anchorFreeze,
  }), 'VERSION_DISCONTINUITY', 'legacy_v1_deadlock_on_recovery_ver2');

  const pA2Freeze = await proveVerifyAndSave({
    proofId: 'partA_v2_freeze_full_recovery', baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.pure_full,
    mode: 'pure_lookup', input: f2.input, snapshot: states[2].snapshot,
    exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
    expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: anchorFreeze,
    nowUnixS: states[2].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  });
  proofs.push(pA2Freeze);
  anchorFreeze = { ver: '2', cfg: states[2].cfgTree.root.toString(), ts_unix_s: states[2].ts };

  const l2 = E.buildFullCircuitInput({
    d, Q, b: 0, K_cov: 4, scopeId, ver: 2, policyBoxes10,
    rules: states[2].rules, cfgTree: states[2].cfgTree, cfgSalts: states[2].cfgSalts,
    rng: auxCsprng, backend: 'ckpt_lookup',
  });
  assert.equal(l2.ok, true);
  const pA2Lock = await proveVerifyAndSave({
    proofId: 'partA_v2_lock_full_recovery', baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.ckpt_full,
    mode: 'ckpt_lookup', input: l2.input, snapshot: states[2].snapshot,
    exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
    expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: anchorLock,
    nowUnixS: states[2].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  });
  proofs.push(pA2Lock);
  anchorLock = {
    ver: '2', cfg: states[2].cfgTree.root.toString(),
    aux: l2.auxTree.root.toString(), ts_unix_s: states[2].ts,
  };

  // 4. ver=3 (cda4c21fb safe next commit): Incremental Freeze-Light & Lock-Light resume seamlessly!
  const f3 = F.buildLightFreezeCircuitInput({
    d, Q, kMax: 4, scopeId, prevVer: 2, newVer: 3, policyBoxes10,
    prevRules: states[2].rules, prevCfgTree: states[2].cfgTree, prevCfgSalts: states[2].cfgSalts,
    newRules: states[3].rules, newCfgTree: states[3].cfgTree, newCfgSalts: states[3].cfgSalts,
  });
  assert.equal(f3.ok, true, `Freeze-Light v2->v3 failed: ${f3.reason}`);
  const pA3Freeze = await proveVerifyAndSave({
    proofId: 'partA_v3_freeze_light_resumed', baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.light_freeze,
    mode: 'light_freeze', input: f3.input, snapshot: states[3].snapshot,
    exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
    expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: anchorFreeze,
    nowUnixS: states[3].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  });
  proofs.push(pA3Freeze);

  const l3 = E.buildLightCircuitInput({
    d, Q, kMax: 4, scopeId, prevVer: 2, newVer: 3, policyBoxes10,
    prevRules: states[2].rules, prevCfgTree: states[2].cfgTree, prevCfgSalts: states[2].cfgSalts,
    prevLocks: l2.locks, prevAuxTree: l2.auxTree, prevAuxSalts: l2.auxSalts,
    newRules: states[3].rules, newCfgTree: states[3].cfgTree, newCfgSalts: states[3].cfgSalts,
    allowInheritance: true,
  });
  assert.equal(l3.ok, true, `Lock-Light v2->v3 failed: ${l3.reason}`);
  const pA3Lock = await proveVerifyAndSave({
    proofId: 'partA_v3_lock_light_resumed', baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.strong_light,
    mode: 'strong', input: l3.input, snapshot: states[3].snapshot,
    exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
    expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: anchorLock,
    nowUnixS: states[3].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  });
  proofs.push(pA3Lock);

  // 5. Seven Negative & Expiry Protocol v2 Security Tests
  const negatives = [];

  // Neg 1: REAL UK MoJ protocol=-1 ALLOW (u_v = 5 from rules 1000,2010,4000,4100,4200) under default strict_fail_closed -> REJECTED!
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: states[0].snapshot, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: f0.input, anchor: null, nowUnixS: states[0].ts + 5, maxAgeS: 3600,
    projectionMode: 'strict_fail_closed',
  }), 'UNPROJECTED_ALLOW_PRESENT', 'real_moj_protocol_all_uv5_rejected_in_strict_mode'));

  // Neg 2: Synthetic IPv6 unprojected ALLOW (u_v = 1) under strict_fail_closed -> REJECTED!
  const snapIpv6Drop = P2.signSnapshotV2(keys.privateKey, {
    scope: scopeId, ver: 4, cfg: states[3].cfgTree.root.toString(),
    ts_unix_s: states[3].ts + 10, unprojected_allow_count: 1,
  });
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: snapIpv6Drop, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: { ...f2.input, ver: '4', cfg_root: states[3].cfgTree.root.toString() },
    anchor: anchorFreeze, nowUnixS: states[3].ts + 15, maxAgeS: 3600,
    projectionMode: 'strict_fail_closed',
  }), 'UNPROJECTED_ALLOW_PRESENT', 'fail_closed_ipv6_unprojected_allow'));

  // Neg 3: Stale / withheld timestamp at acceptance time
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: states[2].snapshot, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: f2.input, anchor: { ver: '0', cfg: states[0].cfgTree.root.toString(), ts_unix_s: states[0].ts },
    nowUnixS: states[2].ts + 7200, maxAgeS: 3600, projectionMode: PROJ_MODE,
  }), 'STALE_SNAPSHOT_TIMESTAMP', 'withholding_stale_timestamp'));

  // Neg 4: Timestamp rollback
  const snapTsBack = P2.signSnapshotV2(keys.privateKey, {
    scope: scopeId, ver: 4, cfg: states[3].cfgTree.root.toString(),
    ts_unix_s: states[2].ts - 10, unprojected_allow_count: 5,
  });
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: snapTsBack, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: { ...f2.input, ver: '4', cfg_root: states[3].cfgTree.root.toString() },
    anchor: anchorFreeze, nowUnixS: states[2].ts + 10, maxAgeS: 3600, projectionMode: PROJ_MODE,
  }), 'TIMESTAMP_ROLLBACK', 'timestamp_rollback_rejected'));

  // Neg 5: Version rollback / replay on FULL re-anchoring
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: states[2].snapshot, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: f2.input, anchor: anchorFreeze,
    nowUnixS: states[2].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  }), 'VERSION_ROLLBACK_OR_REPLAY', 'full_reanchor_replay_rejected'));

  // Neg 6: Incremental skip across rejected ver=1 (attempting Light v0 -> v2 directly)
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: states[2].snapshot, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.light_freeze, whitelist, mode: 'light_freeze',
    input: { ...f3.input, prev_ver: '0', new_ver: '2', prev_cfg_root: states[0].cfgTree.root.toString(), new_cfg_root: states[2].cfgTree.root.toString() },
    anchor: { ver: '0', cfg: states[0].cfgTree.root.toString(), ts_unix_s: states[0].ts },
    nowUnixS: states[2].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  }), 'INCREMENTAL_VERSION_DISCONTINUITY', 'incremental_version_skip_rejected'));

  // Neg 7: Cross-policy substitution under policy-agnostic Exporter signature
  const sshPolicyHash = E.policyHash(makeNonRfc1918Policy(22, 22, 1)).toString();
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: states[2].snapshot, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: sshPolicyHash,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: f2.input, anchor: { ver: '0', cfg: states[0].cfgTree.root.toString(), ts_unix_s: states[0].ts },
    nowUnixS: states[2].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  }), 'POLICY_MISMATCH', 'cross_policy_substitution_rejected'));

  // 6. Continuous status expiry check on read/use (RFC 9334): detects silent withholding!
  const freshnessValid = P2.checkStatusFreshness(anchorFreeze, states[2].ts + 5, 3600);
  const freshnessExpired = P2.checkStatusFreshness(anchorFreeze, states[2].ts + 3601, 3600);
  assert.equal(freshnessValid.status, 'VALID');
  assert.equal(freshnessExpired.status, 'EXPIRED_UNKNOWN');

  const mojUvLedger = [
    { snapshot: 'dcc438def (ver=0)', source_protocol_all_allows: states[0].uvInfo.count, rule_prios: states[0].uvInfo.rule_prios, envelope_u_v: states[0].snapshot.unprojected_allow_count, registered_audit_mode: 'strict_fail_closed', decision: 'REJECTED (UNPROJECTED_ALLOW_PRESENT)' },
    { snapshot: 'dcc438def (ver=0)', source_protocol_all_allows: states[0].uvInfo.count, rule_prios: states[0].uvInfo.rule_prios, envelope_u_v: states[0].snapshot.unprojected_allow_count, registered_audit_mode: PROJ_MODE, decision: 'ACCEPTED (FULL init)' },
    { snapshot: 'c45212d8d (ver=1, PR#6919)', source_protocol_all_allows: states[1].uvInfo.count, rule_prios: states[1].uvInfo.rule_prios, envelope_u_v: states[1].snapshot.unprojected_allow_count, registered_audit_mode: PROJ_MODE, decision: 'REJECTED (UNSAFE / NO_CERT)' },
    { snapshot: '6dffdb7a4 (ver=2)', source_protocol_all_allows: states[2].uvInfo.count, rule_prios: states[2].uvInfo.rule_prios, envelope_u_v: states[2].snapshot.unprojected_allow_count, registered_audit_mode: PROJ_MODE, decision: 'ACCEPTED (FULL recovery, ver 2 > 0)' },
    { snapshot: 'cda4c21fb (ver=3)', source_protocol_all_allows: states[3].uvInfo.count, rule_prios: states[3].uvInfo.rule_prios, envelope_u_v: states[3].snapshot.unprojected_allow_count, registered_audit_mode: PROJ_MODE, decision: 'ACCEPTED (LIGHT resumed, ver 2 -> 3)' },
  ];

  const summary = {
    schema: 'm9_partA_liveness_recovery/v2',
    scope: 'laa-development/general-private/ingress',
    stateless_prf_recomputation_verified: true,
    moj_uv_reconciliation_ledger: mojUvLedger,
    unsafe_pr6919_ver1_rejected: { ok: f1Unsafe.ok, reason: f1Unsafe.reason },
    legacy_v1_deadlock_reproduced: legacyDeadlockRepro,
    continuous_status_freshness_check: { valid_at_5s: freshnessValid, expired_at_3601s: freshnessExpired },
    protocol_v2_recovery_proofs: proofs,
    protocol_v2_negative_tests: negatives,
    all_passed: true,
  };
  fs.writeFileSync(path.join(OUT, 'exp_a_liveness_and_negatives.json'), JSON.stringify(summary, null, 2) + '\n');
  console.log(`[PASS] Part A: 6 recovery/resumed proofs (real u_v=5 under authorized projection) + real u_v=5 strict rejection + ${negatives.length}/7 negatives + status expiry verified.`);
  return summary;
}

async function main() {
  fs.mkdirSync(PROOF_DIR, {recursive:true});
  await E.initPoseidon();
  await runPartA();
  process.exit(0);
}
main().catch(err => { console.error(err); process.exit(1); });
