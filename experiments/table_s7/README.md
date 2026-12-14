# Table S7 · Signed decisions and proof sizes

Table S7 compares one signed plaintext decision with a single-policy Groth16 message. The measurements use three TUM subchains with controlled edits. All commands below start at the repository root.

## Verify the published proof messages

Use Python 3.12 with assertions enabled and Go 1.27.2. Go resolves the versions pinned in [go.mod](../histories/srs/go.mod) and [go.sum](../histories/srs/go.sum). After dependencies are cached the check runs offline.

```sh
python -m pip install cryptography
python -B verify_all.py --s7
```

The command reads [Table_S7_Verification.zip](Table_S7_Verification.zip) into a temporary directory. No local study archives or TUM checkout are needed. The ZIP SHA-256 is `f5852fcee4246c9d900c424ca29639f3094fdd38b4c838548f11dcaaf7543b8e`.

| TUM subchain | Rules | Slots / boxes | Profiles | Binary bytes | JSON bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| filter_1111 | 10 | 16 / 4 | 4 | 531–627 | 1,271–1,428 |
| filter_0 | 58 | 64 / 2 | 6 | 531–659 | 1,271–1,504 |
| filter_1010 | 244 | 256 / 2 | 6 | 531–659 | 1,269–1,505 |

- [verify.py](verify.py) checks the exact inventory, digests and byte ranges against `table.json`. Each record contains one proof in JSON and binary form, its public verification key, signer public key and setup metadata.
- [audit_packages.py](audit_packages.py) checks the binary encoding, Ed25519 signature, field order, anchor continuity and rejection of a changed signed root for each package.
- [verify_fields.go](verify_fields.go) checks each Groth16 pairing and changes one public field at a time, keeping the proof fixed. The release expects 16 accepted originals and 94 rejected changes.

## Recompute public inputs

Follow [the TUM input preparation steps](../../#rebuild-the-tum-inputs) through `prepare_cases.py`. With Node.js 24 and the pinned dependencies, run

```sh
npm ci
python -B verify_all.py --s7 --cases ../tum-inputs
```

This adds an independent check against the prepared cases. [fixtures.py](fixtures.py) checks the edits with the exact oracle. [inputs.cjs](inputs.cjs) builds the expected vectors. [packages.cjs](packages.cjs) checks each vector and signature and repeats the pairing and field-change tests with snarkjs 0.7.5.

## Generate new test keys and measure again

Use PowerShell 7 on Windows, native Circom 2.2.3 on PATH and the tools above. Choose an unused output path outside the repository. The command builds the Go tools, compiles all profiles, runs separate local setups, generates and verifies proofs, then measures the signed checker.

```powershell
./experiments/table_s7/rerun.ps1 -Cases ../tum-inputs -Destination ../s7-run
```

[setup.py](setup.py) creates local benchmark keys. [timing.cjs](timing.cjs) writes the samples and [summary.py](summary.py) produces `table.json` in the new run directory. The public ZIP contains the reported timing aggregates. The verifier uses [the original samples](signed_baseline.json) alongside the ZIP to recompute every cell and compare it with the archived table. Fresh runs produce different latencies, keys and proof bytes. Proving keys, witnesses, private keys, original timings and ACL projections stay out of the ZIP.

## Experimental design

Use the [pinned TUM snapshots](https://github.com/diekmann/net-network/tree/0fb55c5258a2966eb2f818471def853b43356ebb). The June 2016 filter_1111, filter_0 and filter_1010 subchains yield 10, 58 and 244 rules, padded to 16, 64 and 256 positions. See [fixtures.py](fixtures.py) for projections, selected probe boxes, controlled edits and the independent exact-safety checks. The controlled restrictions raise one lower source-port bound. The 64-slot CERT example adds an earlier deny and a covered allow. The 256-slot CERT example widens the restricted allow while keeping its earlier deny. All of these are controlled edits on public base rules.

The timing series measures exactly one warm-up and 50 trials per base. Timed issuance includes a SHA-256 digest of the prepared ACL, a first-match policy check and Ed25519 signing with the cached policy digest. Verification times the Ed25519 check. Serialization, independent oracle checks and circuit setup are outside those timings. Median uses the average of the middle two observations. The 95th percentile uses the 48th order statistic. The byte ranges are minima and maxima over profiles, one package per profile. JSON byte counts can change with proof randomness.

Every profile used a separate fresh local single-party Groth16 setup. These are offline benchmark keys. No private signing keys, witnesses or proving keys are included. Verification checks the selected profiles, examples, signatures, encodings and tested field changes. These results do not constitute a universal security guarantee.

The signing test uses the same single-policy encoding for all samples. A proof package contains the version and relation identifier, eight uncompressed field coordinates, the public-vector length and public signals, two 64-bit integers for scope and version, two 32-byte fields for configuration and policy, and a 64-byte signature. The public signer key and the Groth16 verification key are reusable and excluded from the message length.

## Data credit

Technical University of Munich, Chair for Network Architectures and Services, and contributors to https://github.com/diekmann/net-network . The fixture subset and derived projections are subject to CC BY-NC-SA 3.0. See [the data license](TUM_LICENSE.txt). Transformations include rule normalization, ordered port expansion, chain selection, padding, policy probes and controlled updates. See the [project license](../../LICENSE) for the implementation.
