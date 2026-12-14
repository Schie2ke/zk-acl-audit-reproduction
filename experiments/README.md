# Experiment guide

Start with the [paper map](../#paper-map). Keep raw inputs and generated outputs outside this checkout. Run Python with assertions enabled. The [evidence verifier](release/) is optional for fresh runs.

## Scaling and controlled histories

Use the same Windows toolchain as for the TUM measurements. These two controls use generated tables. They do not describe a real network.

```powershell
$Repo = (Get-Location).Path
$Compiler = (Get-Command circom).Source
./experiments/capacity/reproduce.ps1 -Repo $Repo -Compiler $Compiler -Destination ../capacity-run
./experiments/histories/reproduce.ps1 -Repo $Repo -Compiler $Compiler -Destination ../history-run
```

For Table S8, [initial.py](capacity/initial.py) supplies the initial state at fixed occupancy. The [benchmark](capacity/bench.cjs) times witness generation, proving and verification. Its step files contain timings, proofs and public signals. They do not record a signed snapshot.

The [history seeds](histories/seed/) fix starting positions across the 100-step schedules. The script [summary.py](histories/summary.py) includes per-round totals, matched differences and threshold calculations.

## MoJ

For Section 6.4 run [the bundled verifier](../docs/history.md#section-64). For new replays, [extract.py](moj/extract.py) verifies five local reference files (`moj_pilot/moj_stageB_traces.json`, `moj_pilot/run_stageA_moj_audit.py`, `models.py`, `certificate.py`, `exact_oracle.py`) against pinned SHA-256 digests. Use the public [modernisation-platform](https://github.com/ministryofjustice/modernisation-platform) history with commit `59ef9fccefa072c5d6eb0fef3f1ea56188e600af` available locally.

```powershell
$Repo = (Get-Location).Path
$Compiler = (Get-Command circom).Source
./experiments/moj/replay.ps1 -Repo $Repo -Rerun -Moj ../modernisation-platform -Compiler $Compiler -Destination ../moj-run
```

The 15 snapshots from the four archived histories each have five all-protocol ALLOW rules. In the temporary-block experiment, controls 8, 13 and 15 have none.

Table S9 includes initialization. For the update-only savings in Section 6.4, use `moj/results/paired_savings.csv` in `ACL_Audit_Evidence.zip` or the output of [summary.py](moj/summary.py). Select `comparison=Lock` and `metric=updates` for `cleanup_4_batch_1`, `cleanup_4_batch_2` and `cleanup_4_batch_4`. The `paired_saving_ms` column gives 760.5, 360.8 and 182.5 ms after rounding. For the corresponding S9 comparisons use `metric=total`.

For [Table S14](moj_capacity/) set `ZKREPO` to the absolute checkout path, `MOJ_WORK` to the MoJ run directory and `CIRCOM_NATIVE` to the native compiler. Set `ZKFW_SOURCE` and `ZKFW_NODE_MODULES` to the checkout's circom and node_modules directories. Work in a fresh copy of the moj_capacity scripts with benchkey.exe, prove.exe and verify.exe from the MoJ run. Run these commands in order.

```powershell
python -B build.py
node run.cjs evidence
./verify.exe evidence
node audit.cjs
python -B summarize.py
```

These runs use research-only signing fixtures. The stage A historical extraction is in [moj_pilot](../moj_pilot/). The parser operates on public source history, without access to a live deployment.

## Table S7

The [S7 guide](table_s7/) covers public verification, reconstruction of expected inputs and full regeneration with fresh keys. Run `python -B verify_all.py --s7` for the published records. The 16 S7 samples are separate from the [six local study archives](release/).

## Shared code

[Public input layouts](../circom/shared/public_signals.cjs) define the signed protocol field order. [Replacement witnesses](../circom/shared/replacement.cjs) and the [circuit template](../circom/shared/fw_replace1_N128_Q2_k4.circom) serve the MoJ, Tor and TUM drivers. The Tor cohorts use [one parser and eligibility check](tor_long/source/exit_policy.py).

The smoke test checks the reference model. For the specific supplementary controls in Tables S3 and S15, use the [local supplementary suite](controls/).
