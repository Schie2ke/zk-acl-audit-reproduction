# Submission validation

Checked against the manuscript and supplementary material with assertions enabled using Node.js 24.21.0, snarkjs 0.7.5, circom2 0.2.23, native Circom 2.2.3 and Go 1.27.2.

| Check | Outcome |
| --- | --- |
| Six release archives | 18,326 proofs verified, 18,326 first-field changes rejected |
| Public Section 6.4 and Table S7 packages | 73 proofs verified, 397 individual field changes rejected |
| Table S7 original samples | All timing and size cells reconstructed from 50 trials and signed packages |
| Main Tables 5–7 and supplementary Tables S4–S14, S16–S22 | 21 tables checked at displayed precision |
| Figures 3–6 | Data checked against reconstructed CSVs and recorded MoJ counts and timestamps |
| Table S3 reference model | 500 oracle cases, 9 regressions, 5,000 transitions, 904 forged inputs rejected |
| Table S3 adversarial matrix | 23 cases, rejection layers 6 / 4 / 4 / 9 |
| Table S3 fabricated lock root | 3 protocol rejections |
| Table S3 mapped optimized constraints | 2 valid witnesses accepted, 4 invalid witnesses rejected |
| Table S3 Freeze circuits | 6 positive and 10 negative checks passed |
| Table S3 protocol and freshness | 7 negative envelopes rejected, expired status unknown |
| Table S3 Hybrid transitions | 2 transitions passed, locked increment after certificate downgrade rejected |
| Table S3 overlap | Unsafe deletion rejected by witness generation and optimized target R1CS, anchor retained |
| Table S3 replacement | 3 valid and 9 invalid witnesses, 5 protocol negatives passed |
| Table S15 recovery | 6 Groth16 proofs verified, unsafe revision rejected, full recovery and subsequent increment accepted |

The supplementary controls in `experiments/controls/` compile and execute fresh correctness checks in a separate workspace without altering the archived performance measurements.

The six-archive pairing check perturbs the first public field of each record, while the 73 bundled public proofs are tested across every individual public field. Passing these checks verifies the archived proofs and tested controls for the shipped circuits and inputs.

Fresh benchmark runs require the pinned public input repositories (TUM `net-network`, UK MoJ `modernisation-platform`, Tor CollecTor) and produce fresh local keys, proof bytes and timings.
