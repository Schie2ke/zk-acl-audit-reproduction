# Slot assignment and longer Tor histories

The code for Section 6.5 and Appendix F covers January 2024, 2025 and 2026.

## Verify the published tables

Run Python 3.12 with assertions enabled, from the repository root. If you have the [local evidence](../release/), keep it outside the checkout. Replace the example path with the location of `ACL_Tor_Long_Evidence.zip` (SHA-256 `a8e1b69f0d67b60640afbd985e84b74fd4fd923a085feea4727362799c3321ee`).

```sh
python -B -X utf8 experiments/tor_long/paper.py ../ACL_Tor_Long_Evidence.zip --out ../tor-tables
```

The script checks the archive digest, reads 6,336 short and 2,970 long replay timings, reruns [short.py](short.py) and [long.py](long.py) and compares all 15 CSV files. Omit `--out` to run in a temporary directory. The table check does not perform cryptographic verification.

| Output | Source |
| --- | --- |
| Table S16 and Figure 6 | crossover.csv |
| Table S17 | long_final.csv |
| Table S18 | short_performance.csv and long_performance.csv |
| Figure 7 | long_curves.csv, including initialization |

The two short cohorts each contain 90 observations and share some prefixes. The long screen counts all eligible 32-update segments. It times six examples, one per month and proof-route sequence. These examples give conditional timings. Differences are paired within rounds before taking medians.

## Prepare independent working directories

Use the local archive for the fixed study plans, hashes, earlier population checks and reference logs. The following commands create fresh directories outside the checkout. The slots study uses the distinct experiment, runner and audit modules under [slots](slots/). Both studies use the same exporter in [layout.cjs](layout.cjs).

```powershell
$repo = (Get-Location).Path
$archive = (Resolve-Path ../ACL_Tor_Long_Evidence.zip).Path
python -B experiments/tor_long/prepare.py slots $archive ../slots-work
python -B experiments/tor_long/prepare.py long $archive ../long-work
```

To plot the cumulative differences with Matplotlib, run `python figure.py` in the long working directory. The three sensitivity scripts there read the staged records.

## Run fresh measurements

Use the January 2024, 2025 and 2026 server-descriptors-YYYY-01.tar.xz archives from [Tor CollecTor](https://collector.torproject.org/archive/relay-descriptors/server-descriptors/). The input reader checks their digests against the study plan and verifies descriptor signatures offline. Follow the steps below from the repository root with Node.js 24, Python 3.12, Go 1.27.2, PowerShell 7 and native Circom 2.2.3. Set the path to the descriptor directory. The environment is shared by both working directories.

```powershell
npm ci
python -m pip install cryptography==50.0.2
$archives = (Resolve-Path ../Tor_CollecTor_January).Path
$env:ZKFW_SOURCE = Join-Path $repo 'circom'
$env:ZKFW_NODE_MODULES = Join-Path $repo 'node_modules'
$env:CIRCOM_NATIVE = (Get-Command circom).Source
$env:GOMAXPROCS = '16'
$env:RAYON_NUM_THREADS = '4'
```

In each working directory run the following two commands first.

```powershell
python source/ingest.py $archives
python source/select_cases.py
```

For the slots study use these checks to reconstruct selection, layouts and proof routes.

```powershell
python source/selection_audit.py
python source/screen_check.py
node prepare.cjs
python census.py 5
python verify_layout.py
python paths.py
```

For the long study instead run `python select_long.py private/runs.json`. This selects six representatives using the staged route census. It replaces the short-case input in this working directory. Compare the resulting design_long.json to the original file in the archive.

In either working directory generate fresh local test keys and proofs as follows. Use a new destination each time.

```powershell
$env:ACL_BUILD_ROOT = (Get-Location).Path
python source/rebuild.py
node run.cjs fresh
./verify.exe fresh
node audit.cjs fresh
```

For the short study run `python analyze.py fresh fresh-summary`. For the long study run `python long.py fresh-summary fresh`. Elapsed times and proof randomness will vary. The archive's verification guide covers independent pairing checks of the stored proofs. Use the test material only for offline experiments and keep generated caches, keys, inputs and proofs outside the checkout.
