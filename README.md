# Incremental Zero-Knowledge Compliance Auditing for Ordered Stateless Access Control Lists

This repository accompanies the manuscript. It contains the reference ACL model, Circom circuits, benchmark drivers and verification records for Freeze, Lock, Hybrid-FL, Freeze-Replace and full recomputation. The [paper map](#paper-map) connects figures and tables to their inputs and scripts.

## Start here

Run these commands at the repository root with Python 3.12 and assertions enabled. The first check uses only the standard library.

```sh
python -B verify_all.py
```

The smoke test checks the plaintext oracle, regression cases and four capacity seeds. For all **73 public proofs**, use Node.js 24, npm, Go 1.27.2 and Python with `cryptography`. The first installation and Go module download require network access. Neither a circuit compiler nor the development repository is needed for these checks.

```sh
python -m pip install cryptography
npm ci --ignore-scripts
python -B verify_all.py --public
```

| Study | Included here | Expected results |
| --- | --- | --- |
| [Section 6.4](docs/history.md#section-64) | Four MoJ histories and the four-policy signing experiment | 45 + 12 accepted proofs, 239 + 64 rejected single-field changes, three shared signatures |
| [Table S7](experiments/table_s7/) | Signed proof messages for three TUM inputs | 16 accepted proofs, 94 rejected single-field changes, size ranges in bytes |
| [Six larger archives](experiments/release/) | Verification code and digests, with ZIPs in the release | Given the six matching archives, 18,326 accepted proofs and 18,326 rejections after changing the first public input |

To run only one public study use `node experiments/moj/check_section64.cjs` or `python -B verify_all.py --s7`. The former also computes the timing ranges in Section 6.4 from the archived logs. See the [review guide](docs/reproduction.md) for expected values and limitations.

Download the six evidence archives from [Release v1.0.0](https://github.com/Schie2ke/zk-acl-audit-reproduction/releases/tag/v1.0.0) into a directory outside the repository (for example, `../evidence`), then verify all 18,326 proof records with `python -B verify_all.py ../evidence --records-only --pairings`.

## Rebuild the TUM inputs

Use Git and the [public net-network source](https://github.com/diekmann/net-network/tree/0fb55c5258a2966eb2f818471def853b43356ebb). Choose a new working directory outside both repositories.

```sh
git clone https://github.com/diekmann/net-network.git ../net-network
git -C ../net-network checkout --detach 0fb55c5258a2966eb2f818471def853b43356ebb
python -B experiments/tum/prepare_cases.py ../net-network ../tum-inputs
```

This reconstructs 198 subchain instances across ten snapshots, selects the six benchmark cases and checks the normalized input digest. The resulting `bench_cases.json` feeds all three TUM runners. The full [coverage replay](experiments/tum/) also runs the independent checks and coverage census.

For a semantic replay without a compiler or test keys, install the locked Node dependencies and run both studies from the repository root. The negative cases deliberately violate the policy. The check fails if their predicted decisions change.

```sh
npm ci
python -B experiments/tum/check_edits.py ../tum-inputs/bench_cases.json ../tum-plans
```

### Fresh runs

The Windows measurement scripts use PowerShell 7, Node.js 24, native Circom 2.2.3, Go with the supplied module files and the locked npm dependencies including snarkjs 0.7.5. Install dependencies in the checkout and put the compiler on PATH. Use a new destination for each invocation. Setup, proving and verification are resource intensive.

```powershell
npm ci
$Repo = (Get-Location).Path
$Compiler = (Get-Command circom).Source
$Cases = (Resolve-Path ../tum-inputs/bench_cases.json).Path
./experiments/tum_replacement/rerun.ps1 -Repo $Repo -Compiler $Compiler -Evidence $Cases -Destination ../tum-edits
./experiments/tum753/rerun.ps1 -Repo $Repo -Compiler $Compiler -Evidence $Cases -Destination ../tum-753
./experiments/tum/bench/rerun.ps1 -Repo $Repo -Compiler $Compiler -InputJson $Cases -Destination ../tum-scale
```

Fresh setup generates new keys. Runtimes and proofs will vary.

## Paper map

| Paper location | Implementation and scope |
| --- | --- |
| Tables S1–S2 | [Circuit parameters and hashes](circom/circuits/), [field order](circom/shared/public_signals.cjs) and [protocol checks](circom/protocol_v2.cjs). |
| Table S3 | [Local circuit and protocol checks](experiments/controls/) and the [reference regression suite](run_checkpoint2.py). |
| Table 5 and Tables S4–S6 | [Controlled TUM removals](experiments/tum_replacement/) on 244 and 753 base rules, with and without earlier replacements. Includes batch edits, forced recertification, component timings and unsafe branches. |
| Table S7 | [Signed decision timings and proof sizes](experiments/table_s7/) for 10, 58 and 244 TUM rules. [Public verification ZIP](experiments/table_s7/Table_S7_Verification.zip). |
| Figure 3 and Table S8 | [100-update histories](experiments/histories/) and [fixed-occupancy scaling](experiments/capacity/). These synthetic controls vary load or capacity while holding other inputs fixed. |
| Section 6.4 | [16-slot MoJ timings and multi-policy signature reuse](docs/history.md#section-64) with a separate check of 57 archived proofs. |
| Figures 4–5 and Tables S9–S13, S15 | [MoJ policy extraction](moj_pilot/) and [paired replays](experiments/moj/). The premerge example uses replay order. |
| Table S14 | [Paired MoJ edit capacity](experiments/moj_capacity/) with two ACLs and repeated measurements. |
| Figures 6–7 and Tables S16–S18 | [Tor exit-policy histories](experiments/tor_long/) from January 2024, 2025 and 2026. |
| Table 6 and Tables S19–S20 | [TUM scaling and certificate coverage](experiments/tum/) at entry to the selected IPv4 subchains. |
| Table 7 and Tables S21–S22 | [Controlled 753-entry study](experiments/tum753/) with two-deny coverage, a checkpoint branch and negative controls. |

The [experiment guide](experiments/) lists the supporting scripts, scope of the regression checks and source references for ancillary measurements. The [circuits](circom/circuits/), [state machine](state_machine.py), [certificate search](certificate.py) and [exact oracle](exact_oracle.py) are shared across studies.

## Supplementary tests and figures

Run the [S3 and S15 controls](experiments/controls/) to rebuild circuit and protocol checks in a separate workspace. The [Figure 3–6 scripts](experiments/figures/) use the original measurements and can cross-check the reconstructed CSVs. Table S7 now includes its 50-trial samples for every base. Its public verifier recomputes all timing and size cells.

To verify all six archives from Release v1.0.0 and recompute the manuscript tables in one command, place the six ZIPs in `../evidence` and pass a fresh output directory outside the checkout:

```sh
python -B verify_all.py ../evidence --out ../recomputed-tables --pairings
```

## Scope and provenance

The TUM base rules come from archived firewall snapshots, and the MoJ and Tor replays use public historical configurations. Policies and controlled edits are experimental choices and do not estimate how often operators change rules. See [measurement provenance](docs/history.md) for dataset boundaries and archive scope.

See [LICENSE](LICENSE) for project code, [third-party notices](THIRD_PARTY.md), [MoJ attribution](experiments/moj/LICENSE) and [TUM source and license](experiments/tum/#attribution) for third-party material. The TUM data and corresponding derivatives retain CC BY-NC-SA 3.0 terms. Do not use the research setup or deterministic signing fixtures for deployment.
