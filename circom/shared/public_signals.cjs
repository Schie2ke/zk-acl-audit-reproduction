'use strict';
// Public signal order shared by the protocol and replay drivers.
const LAYOUTS = {
  pure_lookup: ['scope_id','ver','cfg_root','policy_hash'],
  ckpt_lookup: ['scope_id','ver','cfg_root','aux_root','policy_hash'],
  strong: ['scope_id','prev_ver','new_ver','prev_cfg_root','prev_aux_root','new_cfg_root','policy_hash'],
  cert: ['scope_id','prev_ver','new_ver','prev_cfg_root','prev_aux_root','new_cfg_root','new_aux_root','policy_hash'],
  light_freeze: ['scope_id','prev_ver','new_ver','prev_cfg_root','new_cfg_root','policy_hash'],
  cert_freeze: ['scope_id','prev_ver','new_ver','prev_cfg_root','new_cfg_root','policy_hash'],
};
module.exports = {LAYOUTS};
