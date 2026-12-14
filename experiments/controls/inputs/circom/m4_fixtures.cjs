'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const E = require('./fw_zk_engine.cjs');
const HERE = __dirname;
const circuitName = (mode, n = 64, k = 12) => ({
  pure_lookup: `fw_full_pure_lookup_N${n}_Q2_b2_K${k}`,
  ckpt_lookup: `fw_full_ckpt_lookup_N${n}_Q2_b2_K${k}`,
  light: `fw_delta_light_N${n}_Q2_k4`,
  strong: `fw_delta_light_strong_N${n}_Q2_k4`,
  cert2: `fw_delta_cert_N${n}_Q2_k2_b2`,
})[mode];

function trace(n) {
  return JSON.parse(fs.readFileSync(path.join(HERE, '..', `trace_N${n}_Q2.json`)));
}
function initial(n, seed = 4001) {
  const t = trace(n), d = Math.log2(n), rng = E.makeRng(seed);
  const policyBoxes10 = t.forbidden_boxes.map(E.box9to10);
  const rules = t.init_rules.map(E.parseRuleObj);
  return { t, d, rng, rules, policyBoxes10, ...E.buildStateFromRules(d, rules, rng) };
}
function full(s, rules = s.rules, state = s, backend = 'ckpt_lookup', k = 12, ver = 0) {
  const result = E.buildFullCircuitInput({ d: s.d, Q: 2, b: 2, K_cov: k,
    scopeId: 100, ver, policyBoxes10: s.policyBoxes10, rules,
    cfgTree: state.cfgTree, cfgSalts: state.cfgSalts, rng: s.rng, backend });
  assert(result.ok, `FULL ${backend} N=${rules.length} K=${k}: ${result.reason}`);
  return result;
}
function deltaArgs(s, nextRules, state, ver, kMax = 4) {
  return { d: s.d, Q: 2, b: 2, kMax, maxAuxUpds: kMax === 2 ? 8 : 12,
    scopeId: 100, prevVer: ver, newVer: ver + 1, policyBoxes10: s.policyBoxes10,
    prevRules: s.rules, prevCfgTree: s.cfgTree, prevCfgSalts: s.cfgSalts,
    prevLocks: s.locks, prevAuxTree: s.auxTree, prevAuxSalts: s.auxSalts,
    newRules: nextRules, newCfgTree: state.cfgTree, newCfgSalts: state.cfgSalts, rng: s.rng };
}

function fixtures(n) {
  const s = initial(n), k = n === 64 ? 12 : 28;
  const f = full(s, s.rules, s, 'ckpt_lookup', k);
  Object.assign(s, { locks: f.locks, auxTree: f.auxTree, auxSalts: f.auxSalts });
  const free = s.rules.findIndex(r => r.actionCode === 0);
  const fixtures = [];
  function deltaCase(id, changed, mode, kMax = 4) {
    const rules = s.rules.slice(); changed(rules);
    const state = E.buildStateFromRules(s.d, rules, s.rng, s.cfgTree, s.cfgSalts, s.rules);
    const a = deltaArgs(s, rules, state, 0, kMax);
    const result = mode === 'cert' ? E.buildCertCircuitInput(a)
      : E.buildLightCircuitInput({ ...a, allowInheritance: mode === 'strong' });
    assert(result.ok, `${id}: ${result.reason}`);
    fixtures.push({ id, mode, input: result.input,
      name: circuitName(mode === 'cert' ? `cert${kMax}` : mode, n),
      anchor: { ver: '0', cfg: s.cfgTree.root.toString(), aux: s.auxTree.root.toString() } });
  }
  const harmless = rules => { rules[free] = { prio: 3500, action: 'ALLOW', actionCode: 2,
    box10: [0, 4294967295, s.policyBoxes10[0][2], s.policyBoxes10[0][2] + 255, 0, 65535, 443, 443, 1, 0] }; };
  deltaCase(`N${n}_weak_harmless`, harmless, 'light');
  deltaCase(`N${n}_strong_harmless`, harmless, 'strong');
  const inherited = s.rules.findIndex(r => r.actionCode === 2 && s.policyBoxes10.some(p => !E.boxIsEmpty(E.boxIntersect(r.box10, p))));
  deltaCase(`N${n}_strong_inherited`, rules => {
    const r = rules[inherited]; rules[inherited] = { ...r, prio: r.prio + 1,
      box10: [...r.box10] }; rules[inherited].box10[7]--;
  }, 'strong');
  const risky = rules => { rules[free] = { prio: 3500, action: 'ALLOW', actionCode: 2,
    box10: [s.policyBoxes10[0][0], s.policyBoxes10[0][1], s.policyBoxes10[0][2],
      s.policyBoxes10[0][2] + 255, 0, 65535, 3260, 3440, 1, 1] }; };
  deltaCase(`N${n}_cert2_risky`, risky, 'cert', 2);
  for (const cap of n === 64 ? [8, 12] : [28]) {
    for (const mode of ['pure_lookup', 'ckpt_lookup']) {
      const result = full(s, s.rules, s, mode, cap);
      fixtures.push({ id: `N${n}_${mode}_K${cap}`, mode, name: circuitName(mode, n, cap), input: result.input, anchor: null });
    }
  }
  return fixtures;
}

module.exports = { initial, fixtures };
