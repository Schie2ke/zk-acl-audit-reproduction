# Supplementary controls

This directory contains the inputs and executable checks used for Tables S3 and S15. All required source files are included in this checkout.

## Reference model

Use Python 3.12 with assertions enabled, from the repository root.

```sh
python -B experiments/controls/reference.py ../reference.json
```

The fixed settings check 500 oracle cases, nine regressions, 5,000 transitions and 904 specified forged inputs. The output records each suite result.

## Circuit and protocol checks

Install the locked npm dependencies and Go 1.27.2, then use a separate workspace. First setup and module downloads need network access. The checks compile Circom 2.2.3, create new test keys and generate the six proofs used for the S15 recovery. They can require several gigabytes and several minutes.

```sh
npm ci --ignore-scripts
python -B experiments/controls/rebuild.py ../supplementary-checks
```

By default the locked circom2 0.2.23 package supplies the compiler. To use a native Circom 2.2.3 binary, set CIRCOM_NATIVE to its path. The supplied Go setup creates research keys with a deterministic test procedure. These keys are unsuitable for deployment.

The command prepares all circuit artifacts, runs every control below and writes PASS.json. A failed command stops the run. A prepared workspace supports --tests-only. Use --build-only to compile without executing the controls. The --check-results option validates retained reports without rerunning their tests. Keep the same checkout and input files when resuming.

| Table S3 row | Local executable or output |
| --- | --- |
| Reference model | reference.py |
| 23 adversarial cases and rejection layers | run_m4_correctness.cjs, run_m4_inheritance_checks.cjs, run_m4_lookup_lock_check.cjs, run_m5b_security_evidence.cjs and run_m5b_formal_r1cs_upgrade.cjs |
| Three fabricated predecessor roots | run_m5b_security_evidence.cjs |
| Two valid and four invalid mapped witnesses | run_m5b_formal_r1cs_upgrade.cjs |
| Six positive and ten negative Freeze checks | run_m6_correctness.cjs |
| Seven protocol rejection cases and freshness expiry | run_m9_protocol_v2.cjs |
| Two Hybrid transitions and one rejection | run_m10_hybrid_fl.cjs |
| Load-bearing overlapping deny deletion | m11_overlap/run_overlap_groth16.cjs and m11_overlap/check_production_r1cs.cjs |
| Three valid and nine invalid replacement witnesses, five protocol negatives | m12_replacement/checks.cjs |

Paths in the table are relative to inputs/circom. Outputs are written inside the separate workspace. The observer circuits generate diagnostic witnesses only. Their mapped witnesses are checked against the unchanged optimized target constraints. They are not used as acceptance circuits.

Table S15 is exercised by run_m9_protocol_v2.cjs. The test initializes from the corrected snapshot, injects the premerge error, retains its anchor, accepts a later full recovery and resumes an increment. Its six new Groth16 proofs must verify. Seven negative envelopes must fail and expired status must become unknown. Replay versions follow the experiment order, as specified in the paper.

## Fixtures and scope

The 64- and 256-slot fixtures retain the initial rules and policy boxes; the control scripts construct edits directly. The 128-slot overlap trace is retained in full for both the overlap and replacement controls, using the shared circuit template in `circom/shared/fw_replace1_N128_Q2_k4.circom`.

The fixture module `m4_fixtures.cjs` supplies the positive and negative inputs for the compiled lookup and incremental checks. The overlap driver runs the semantic 32-step trace and tests the malicious witness against the optimized target R1CS. None of these controls replace or rerun the archived benchmark timings.
