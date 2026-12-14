'use strict';
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const P2 = require('./protocol_v2.cjs');
function runHybridAnchorSecurityTests() {
  // Verify exact asymmetric Hybrid-FL anchor transition rules:
  //   1. Checkpoint/Lock + light_freeze ==> RETAINS anchor.aux (sound by Theorem thm:hybrid-fl)
  //   2. Checkpoint/Lock + cert_freeze  ==> DROPS anchor.aux (prevents citing unlocked DENY while keeping aux!)
  //   3. Subsequent Lock-Light after cert_freeze ==> REJECTED (LOCK_ANCHOR_MISMATCH)!
  const lockAnchor = { ver: '5', cfg: '111', aux: '999', ts_unix_s: 1700000000 };
  const snap6 = { ver: '6', cfg: '222', ts_unix_s: 1700000010 };
  const afterFL = P2.advanceAnchorV2(lockAnchor, 'light_freeze', snap6, {});
  assert.equal(afterFL.aux, '999', 'Lock + light_freeze must retain aux');

  const afterFC = P2.advanceAnchorV2(lockAnchor, 'cert_freeze', snap6, {});
  assert.equal(afterFC.aux, undefined, 'Lock + cert_freeze must drop aux');

  // Verify checkEnvelopeV2 rejects Lock-Light immediately after cert_freeze downgrade
  const keys = crypto.generateKeyPairSync('ed25519');
  const snap7 = P2.signSnapshotV2(keys.privateKey, {
    scope: '500', ver: '7', cfg: '333', ts_unix_s: 1700000020, unprojected_allow_count: 0,
  });
  const wl = new Map([['fw_delta_light_strong_N64_Q2_k4', 'strong']]);
  let errMsg = null;
  try {
    P2.checkEnvelopeV2({
      snapshot: snap7, publicKey: keys.publicKey, expectedScope: '500', expectedPolicy: '777',
      name: 'fw_delta_light_strong_N64_Q2_k4', whitelist: wl, mode: 'strong',
      input: { scope_id: '500', policy_hash: '777', prev_ver: '6', new_ver: '7', prev_cfg_root: '222', prev_aux_root: '999', new_cfg_root: '333' },
      anchor: afterFC, nowUnixS: 1700000025, maxAgeS: 3600, projectionMode: 'strict_fail_closed',
    });
  } catch (err) {
    errMsg = err.message;
  }
  assert.equal(errMsg, 'LOCK_ANCHOR_MISMATCH');
  return {
    lock_plus_light_freeze_retains_aux: true,
    lock_plus_cert_freeze_drops_aux: true,
    lock_light_after_cert_freeze_rejected: errMsg,
  };
}

console.log(runHybridAnchorSecurityTests());
process.exit(0);
