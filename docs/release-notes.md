# v1.0.0 — Submission reproduction

This release accompanies the manuscript *Incremental Zero-Knowledge Compliance Auditing for Ordered Stateless Access Control Lists* and its Supplementary Material.

It includes the reference ACL model, Circom circuits, benchmark drivers, local Table S3 and Table S15 circuit and protocol controls, the Section 6.4 and Table S7 public verification packages (73 proofs and 50-trial timing samples), and plotting scripts for Figures 3–7.

The six attached evidence ZIPs contain only the data, logs, verification keys, licenses and 18,326 proof records used for the reported tables and figures. `SHA256SUMS-evidence.txt` pins the exact SHA-256 digest of each archive.

## Verification summary

- **Bundled public checks** (`python -B verify_all.py --public`): verifies 73 proofs (45 + 12 for Section 6.4, 16 for Table S7), rejects 397 individual single-field perturbations, and recomputes all Table S7 timing and size cells.
- **Six-archive verification** (`python -B verify_all.py ../evidence --out ../recomputed-tables --pairings`): verifies 18,326 Groth16 proofs, rejects all 18,326 first-field perturbations, and reproduces all 21 archived manuscript and supplementary tables (Tables 5–7 and Tables S4–S14, S16–S22).
- **Local S3 and S15 controls** (`python -B experiments/controls/rebuild.py ../supplementary-checks`): rebuilds the circuit, protocol and recovery controls in a separate workspace.

Original benchmark measurements are preserved in the evidence archives. Fresh circuit setup generates new local test keys and changes proof bytes and runtimes. See `README.md`, `docs/reproduction.md` and `docs/history.md` for installation, scope and source attribution.
