# Measurement provenance

For reproduction commands see the [paper map](../#paper-map) and [experiment guide](../experiments/). This page records dataset provenance and archive scope. All public proof checks read only files shipped in this repository and Release v1.0.0.

## Supplementary checks

- Tables S3 and S15 have [local executable controls](../experiments/controls/) covering the reference model, compiled circuits, protocol checks and recovery transitions.
- [Table S7](../experiments/table_s7/) uses three June 2016 TUM subchains (`filter_1111`, `filter_0`, `filter_1010`) with independent offline benchmark setups and 50-trial signed-checker timing samples. Fixed protocol domain strings are part of the signed byte encoding.
- The TUM scaling and controlled-edit studies reconstruct inputs from the pinned public `net-network` snapshot (`0fb55c5258a2966eb2f818471def853b43356ebb`). The [Tor exit-policy parser](../experiments/tor_long/source/exit_policy.py) preserves the eligibility cohort used in the archived selection files.

## Section 6.4

Both a source ZIP and a clone contain the required records. From the repository root, install the locked dependencies and run the [Section 6.4 check](../experiments/moj/check_section64.cjs).

```sh
npm ci --ignore-scripts
node experiments/moj/check_section64.cjs
```

The script validates the SHA-256 digest of [the bundled JSON](../experiments/moj/section64.json), which retains the archived timing logs, 57 proof records and four verification keys for the two 16-slot MoJ studies. It verifies Ed25519 signatures against the archived test keys and checks each Groth16 proof with snarkjs, then mutates one public input at a time (replacing zero with one and any other value with zero) and stops if a proof fails or a mutated input is accepted.

| Measurement | Bundled record in `section64.json` | Proofs accepted | Individual changes rejected |
| --- | --- | ---: | ---: |
| Four 16-slot MoJ histories | `m6_spectrum/spectrum_replays.json` | 45 | 239 |
| Signature reuse across four policies | `m9_protocol_v2/exp_b_multi_policy_retroactive.json` | 12 | 64 |

The first batch covers three methods on four initial states and eleven updates per method under policy-bound snapshots. Total times include initialization, and update speedup divides FULL-PURE update time by each method's update time on the same history. See [policy and case selection](../moj_pilot/).

The second batch uses three five-field snapshots whose signatures are shared across all four policies. The script reads the recorded signing time and aggregates per-policy step times from the archived logs without rerunning the benchmark.

These checks cover the specified single-field perturbations on these 57 records and do not by themselves establish general circuit soundness.

## Archive scope

Release v1.0.0 attaches six self-contained evidence ZIPs covering all studies reported in the manuscript and supplementary material:

- `ACL_Audit_Evidence.zip` (6,508 proofs): fixed-occupancy scaling (Table S8), 100-update histories (Figure 3), and 32-slot MoJ replays (Figure 5, Tables S9–S13, including the 12 failed attempts for the premerge error).
- `ACL_Capacity_Evidence.zip` (1,840 proofs): MoJ paired edit-capacity comparisons (Table S14).
- `ACL_Tor_Long_Evidence.zip` (9,306 proofs): January 2024–2026 Tor exit-policy histories (Figures 6–7, Tables S16–S18).
- `TUM_ACL_Evidence.zip` (108 proofs): TUM subchain scaling and multi-deny coverage census (Table 6, Tables S19–S20).
- `TUM753_Evidence.zip` (202 proofs): controlled updates on the 753-entry two-deny subchain (Table 7, Tables S21–S22).
- `TUM_Replacement_Evidence.zip` (362 proofs): controlled deny removals on the 244- and 753-entry subchains (Table 5, Tables S4–S6).

The [archive verifier](../experiments/release/) checks each archive by SHA-256 digest and verifies all 18,326 proof records. The 16 public Table S7 records and 57 Section 6.4 records have separate manifests and per-field verification scripts.
