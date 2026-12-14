# Controlled updates on the 753-entry TUM subchain

Use the [release guide](../release/) for checksums and the complete inventory. This folder contains the executable analysis code for Section 6.6, Table 7 and Supplement G.5–G.6. The matching archive is `TUM753_Evidence.zip`.

The 753 ordered entries come from the June 2016 filter_109 snapshot. The policy, updates, duplicate deny and negative cases were constructed for this experiment. The first four transitions edit one existing allow while holding the other 752 entries fixed. Compare forced recertification with LIGHT on V1, V2 and V4. V3 widens the allow. V7 deletes the inserted copy. The alternative B7 starts at V6 and deletes the original. Only V1–V9 contribute to the nine-update total. Timings exclude initialization and search. Search costs are measured separately.

- `per_step.csv` records all 39 transition and circuit combinations. Each has five timed observations.
- `paths.csv` assigns one measurement to each matching schedule and round. The projected preservation flag only evaluates a predicate.
- `comparisons.csv` reports ratios calculated within rounds and then summarized. The proof inventory also includes two initializations and five warm-ups.
- [semantics.py](semantics.py) checks 16 states and 42 packet probes. [check.cjs](check.cjs) verifies proofs, signatures, public inputs, anchor chains and replay controls. Five unsafe states failed during input construction. Ten separate negative controls exercise old proofs against other signed snapshots.

## Local checks

Set `$Repo` to the absolute checkout path. Use Python 3.12 and install the locked Node dependencies in the checkout. Run the commands in a fresh extraction of `TUM753_Evidence.zip`. The archived scripts use an earlier module layout. Keep them intact for the manifest and run the checkout scripts against the extracted data.

```powershell
$study = Join-Path $Repo 'experiments/tum753'
python -B "$study/summarize.py"
if ($LASTEXITCODE) { throw 'initial archive check failed' }
$env:ZKFW_SOURCE = Join-Path $Repo 'circom'
$env:ZKFW_NODE_MODULES = Join-Path $Repo 'node_modules'
python -B "$study/semantics.py" $Repo
if ($LASTEXITCODE) { throw 'semantic check failed' }
node "$study/check.cjs"
if ($LASTEXITCODE) { throw 'proof check failed' }
python -B "$study/summarize.py"
```

The checker requires a Pure predecessor for REPLACE-1 at V7. It also tests rejection with a Lock predecessor and with no predecessor. The final summary checks the regenerated files against the original manifest.

For fresh timings, use the repository version of [rerun.ps1](rerun.ps1) from PowerShell 7 with native Circom 2.2.3, Node.js 24, the repository dependencies and Go 1.27.2. First [generate the inputs from the public source](../../#rebuild-the-tum-inputs). The runner accepts the generated file or the original TUM archive. Supply a new destination outside the checkout.

```powershell
./experiments/tum753/rerun.ps1 -Repo $Repo -Compiler $Compiler -Destination $NewFolder -Evidence ../tum-inputs/bench_cases.json
```

Source snapshots and derived data retain [TUM attribution and CC BY-NC-SA 3.0 terms](../tum/#attribution). The [release guide](../release/) lists the transformations and limits on interpretation.
