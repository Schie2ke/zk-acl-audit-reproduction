# Proof costs and certificate coverage on TUM firewall subchains

Section 6.6 and Appendix G use ten historical IPv4 snapshots of one TUM firewall. The study starts at entry to a numbered subchain called directly by FORWARD, with state NEW and either a TCP SYN packet or a UDP datagram. It excludes interface selection and decisions before subchain entry. All evaluation runs locally.

## Reconstruct Tables 6, S19 and S20

From the repository root, run Python 3.12 with assertions enabled. The table script uses the standard library and a local copy of the separate evidence archive. Replace the paths below with your own. See [the release guide](../release/) for the evidence files and [the nine-update trace](../tum753/) for Table 7 and Tables S21–S22.

```sh
python -B -X utf8 experiments/tum/paper.py ../TUM_ACL_Evidence.zip --out ../tum-tables
```

Omit `--out` to print the results only. Each run with `--out` needs a new output directory.

- **Table 6** uses 18 original-table measurements and 54 paired update measurements. The first four rows use service restrictions with zero allow intersections. The final two rows reuse two ACLs with different prohibitions. An update raises one allow rule's lower source-port bound from 0 to 1,024. This is a controlled edit. Full, Freeze and Lock prove the same revised table. Each speedup is the median of three within-round ratios, excluding initialization.
- **Table S19** reports component medians and observed ranges for the unmodified subchains. Multiport expansion turns 275 applicable source rules into 1,204 ordered entries for the largest case, with 2,048 slots including padding.
- **Table S20** separates the all-address, host-based and rule-derived tests. A pair is eligible when it is safe under first-match semantics and has at least one intersection with an allow. Every such intersection must have a certificate. Depth zero covers 160 of 240 host-based and 758 of 952 rule-derived eligible pairs. Depth one covers the remainder, all on filter_109. The two samples can overlap. The all-address panel has an empty denominator.

The script checks pair counts, solver results and independent geometric checks. It uses recorded measurements and performs no cryptographic pairings.

## Recompute the coverage study

The [TUM snapshot directory](https://github.com/diekmann/net-network/tree/0fb55c5258a2966eb2f818471def853b43356ebb/configs_chair_for_Network_Architectures_and_Services) is pinned to commit `0fb55c5258a2966eb2f818471def853b43356ebb`. If you already have this checkout, only the last command is needed.

```sh
git clone https://github.com/diekmann/net-network.git ../net-network
git -C ../net-network checkout --detach 0fb55c5258a2966eb2f818471def853b43356ebb
python -B -X utf8 experiments/tum/replay.py ../net-network ../tum-work
```

Use a fresh directory outside both checkouts. [replay.py](replay.py) checks the source bytes, preserves rule order, rebuilds 198 subchain instances and compares their projections on 342,821 sampled inputs. It runs [the certificate search](cov/cover.py), [independent geometric checks](cov/independent.py), [host enumeration](grid.py) and [a separate interval sweep](grid_check.py). It regenerates `bench_cases.json` for the six timed cases. To compare generated CSV files and inputs with the original measurements, append `--check ../TUM_ACL_Evidence.zip`. No traffic is sent to any address in the data.

## Generate and verify fresh proofs

Use the [benchmark runner](bench/rerun.ps1) in this checkout. For the Windows runner, use PowerShell 7, Node.js 24, snarkjs 0.7.5 from the lockfile, Go 1.27.2 and native Circom 2.2.3. Set the compiler location to your executable. Run the preceding replay first.

```powershell
npm ci
$repo = (Get-Location).Path
$compiler = (Get-Command circom).Source
./experiments/tum/bench/rerun.ps1 -Repo $repo -Compiler $compiler -InputJson ../tum-work/bench_cases.json -Destination ../tum-proofs
```

[The runner](bench/rerun.ps1) builds the four circuit capacities with local test keys. It generates a separate initial anchor for Freeze and Lock, rotates execution order, checks signatures and public inputs, and verifies proofs using snarkjs and the independent Go verifier. Expect 84 records in `proofs` and 24 under `static/proofs`, including 12 initializations and 24 warm-ups. The pairing verifier also checks each proof against a modified scope identifier. Setup, private input preparation, signing, communication and anchor management are outside the timing window. Fresh randomness and hardware load affect the measurements.

`TUM_ACL_Evidence.zip` works with `paper.py` and `replay.py`. For an independent aggregation check, extract the ZIP into a new directory and run `python -B audit.py` inside it. Use the [archive verifier](../release/) for pairing checks. Test keys and public fixtures are for offline experiments only.

## Attribution

Source snapshots by the Chair for Network Architectures and Services, Technical University of Munich, and contributors to [net-network](https://github.com/diekmann/net-network). The data and derived TUM records retain [CC BY-NC-SA 3.0](https://creativecommons.org/licenses/by-nc-sa/3.0/). Changes include subchain selection, interval normalization, port expansion, experimental prohibitions, controlled restrictions and aggregate measurements. See also [Diekmann et al., Verified iptables Firewall Analysis and Verification](https://doi.org/10.1007/s10817-017-9445-1). The extraction and sampled checks here were implemented separately.
