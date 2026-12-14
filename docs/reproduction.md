# Review guide

## What the public check does

Run `python -B verify_all.py --public` after [installing the dependencies](../#start-here). This checks the local file manifest (`SHA256SUMS`), runs the reference-model smoke tests and verifies the two bundled public proof collections. Any error stops the run. Successful output ends with `PASS: 73 public proofs and 397 rejected single-field changes.`

The [Section 6.4 verifier](../experiments/moj/check_section64.cjs) checks Ed25519 signatures, Groth16 proofs and archived field relationships. The [Table S7 verifier](../experiments/table_s7/verify.py) checks signed packages, public fields, serialized sizes and recomputes every timing and size cell from the 50-trial samples and signed packages. Neither command regenerates proofs or re-measures prover speed.

## Section 6.4

The archived measurements reproduce the following ranges over the four 16-slot MoJ histories. Totals include the initial proof, and each update speedup compares update time with FULL-PURE on the same history.

| Method | Total time (s) | Update speedup |
| --- | ---: | ---: |
| FULL-PURE | 6.06–10.47 | 1.00× |
| Freeze | 4.64–7.68 | 1.46–1.53× |
| Lock | 5.58–8.61 | 1.26–1.36× |

In the separate four-policy test, committing to and signing three snapshots took 9.00 ms in the log. Initialization took 1.68–1.80 s per policy and two updates took 2.13–2.31 s. The [case-selection notes](../moj_pilot/) document the MoJ policy files and history selection.

## Extending the check

- For Table S7, [rebuild the TUM inputs](../#rebuild-the-tum-inputs) and run `python -B verify_all.py --s7 --cases ../tum-inputs` to derive expected public inputs independently.
- Download the six archives attached to Release v1.0.0 and follow the [archive guide](../experiments/release/) to recompute the paper tables and verify all 18,326 Groth16 proofs. The six-archive pairing verifier perturbs the first public signal only, whereas the 73 bundled public proofs are checked across every individual public field.
- For fresh benchmark runs, follow the [experiment guide](../experiments/). Preserve the pinned input revisions and report compiler, hardware, worker limits and timing boundaries; fresh setup changes keys, proof bytes and timings.

## Additional checks

[Table S3 and S15 controls](../experiments/controls/) rebuild the circuit tests and exercise the recovery protocol in a separate workspace. [Figures 3–6](../experiments/figures/) can be redrawn from the bundled measurements and cross-checked against reconstructed CSVs. Figure 7 is plotted by `experiments/tor_long/figure.py`.

## Scope of verification

The public checks and six-archive pairing verification validate the recorded proofs, signatures, public inputs and table aggregations for the benchmark keys and inputs shipped in Release v1.0.0. Passing these checks confirms artifact reproducibility and the tested negative controls; it does not substitute for a formal security proof or live deployment hardening.
