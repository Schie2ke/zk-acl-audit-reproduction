# Controlled deny removals on two TUM firewall subchains

This research package accompanies Table 5 of the main article and Tables S4 to S6 of the supplement. The two bases are expanded rules from the same TUM snapshot, sampled under two deliberately chosen policy probes. The edits, release order, policy probes, salts, signing seed and timestamps are experimental choices. The traces do not estimate the frequency of operational edits.

## Rebuild from the public source

[Prepare the inputs](../../#rebuild-the-tum-inputs) from the pinned public net-network revision. No archived proofs are required for a fresh run. From the repository root use the following Windows command after installing the toolchain described below.

```powershell
./experiments/tum_replacement/rerun.ps1 -Repo $Repo -Compiler $Compiler -Destination $NewFolder -Evidence ../tum-inputs/bench_cases.json
```

## Recompute the tables from local evidence

Set `$Repo` to the absolute checkout path in PowerShell 7. Use Python 3.11 or later with assertions enabled. Run these commands in a fresh extraction of `TUM_Replacement_Evidence.zip`. Keep the archived scripts intact for the manifest. They use an earlier module layout, so run the scripts from the checkout against the extracted data.

    $study = Join-Path $Repo 'experiments/tum_replacement'
    python -B "$study/summarize.py"
    if ($LASTEXITCODE) { throw 'initial archive check failed' }
    python -B "$study/audit.py"

`summarize.py` checks the unsigned SHA-256 manifest and recomputes each CSV. `audit.py` reconstructs the routes from the experimental design and checks the raw timing order and all published cells without importing the first program. Neither command verifies curve pairings. A digest manifest detects accidental changes but does not authenticate the publisher.

| File | Contents |
| --- | --- |
| table5.csv | Per-method counts and median times for nine one-slot updates. The total adds initialization to each individual trial. |
| schedules.csv | Unrounded update and total times by arm, method and trial. |
| tableS4.csv | Four separate removals versus one batch from version 3. Equivalent rows are shown once in the supplement. |
| tableS5.csv | The restriction and priority change proved with LIGHT and with forced CERT. |
| tableS6.csv | Exact circuit dimensions and component medians on selected inputs. |
| comparisons.csv | Within-trial total time ratios and paired time differences. Numerators and denominators are explicit. |
| trials.csv | Per-proof measurements, trial, order and SHA-256 input digests. |
| profiles.json | Dimensions read directly from R1CS headers, and hashes of the header and the WASM witness generator. |
| plan_*.json | Signed states, transitions, policy identifiers, locks, eligibility checks and per-circuit input hashes. |
| signed_inputs_*.json | Input and predecessor checks before proof verification. |
| semantics_*.csv | Ordered rule digests and exact policy results, including negative controls. |
| route_checks_*.json | Verified anchor transitions for each mechanism in each trial. |
| checks_*.json | Public-input, signature, stale-anchor and rebinding controls. |
| proofs/ | Public verification keys, metadata and original proof records. |

## Experimental design

S10_filter_1010_deny-0009 contains 244 rules and one deny. S10_filter_109_hull-0047 contains 753 rules. The first box in each probe has ten and nine at-risk allows, respectively. Each risk in the larger table needs two denies. The second box involves no allow. In the larger table its only matches in U are original denies at zero-based slots 710, 713, 719 and 722. In the smaller table we add four test denies at slots 244 to 247 and shift the original priority labels by one, preserving the original relative order. Counts in the table headings give base sizes, while the active counts in semantics_*.csv include the edits.

For each base we constructed two sequences. U has no qualifying earlier replacement. E supplies an earlier covering deny for the four targets. Slots, priorities and the exact second box are specified in plan.cjs and independently reconstructed in semantics.py.

| Suffix | Transition |
| --- | --- |
| 0 | Initialize a new anchor. |
| 1 | Raise the lower source port bound of allow 39 or 735 to 1,024. |
| 2 | Move that allow later in the priority order. |
| 3 | Widen the allow by reducing the lower bound to 512. |
| 4 to 7 | Remove the four unlocked, policy-intersecting denies one at a time. |
| 8 | Insert a duplicate of locked deny 0 or 709. In U it follows the original but precedes dependent allows. In E it precedes the original. |
| 9 | Remove the locked original. The checkpoint locks the copy. |
| B | Branch from version 3 and delete the four targets together. The normalized table equals version 7. |
| N | Branch from version 7 and delete the locked original without adding a copy. Exact policy evaluation finds a violation. |

All slots are zero-based. U and E identify independent test scopes. A branch uses its indicated predecessor and never follows the other branch. The same circuit and signed input within one trial incur their full measured cost in every method using them. FULL-PURE is measured at initialization and on actual Freeze fallbacks. There is no nine-step always-full timing in this experiment. The projectedOK field evaluates a necessary preservation test for each edited deny and gives no timing for an additional circuit.

Both capacities use two policy boxes, depth two, a risk budget of 28, four LIGHT or REPLACE-1 edit slots, two CERT edit slots and up to eight new locks. Circuit keys are local single-party test keys. They must not be used in production. The seven circuit codes are pure (FULL-PURE), ckpt (FULL-CKPT), freeze (FREEZE-LIGHT), lock (LOCK-LIGHT), fc (FREEZE-CERT), lc (LOCK-CERT) and replace (REPLACE-1). The replacement circuit has its own verification key despite a public layout shared with FREEZE-CERT.

## Timing and checks

Each size has seven warm-ups and 58 different circuit inputs in each of three measured rounds. We alternate U/E order, rotate circuits within transitions and prove serially. The retained experiment has 362 distinct proof records. Of these, 14 are warm-ups, 24 are measured initializations and 324 are measured updates including branch and forced-CERT controls. Replication measures timing variability on the selected edits.

Each cryptographic duration sums WASM witness generation, native Go proving with row-by-row constraint checks, and snarkjs verification with signal matching. We exclude circuit and key generation, process startup, input assembly, search, signing, anchor management, IPC, witness file transfer and network traffic. A component median need not add to the median of sums. A paired ratio is computed before the median. For Tables 5 and S4 prefix times are treated as specified in the table notes.

The checks cover all 14 benchmark keys. The independent Go verifier accepted all 362 original proofs and rejected 362 changes to the scope field. The snarkjs verifier accepted the same proofs and rejected all 2,148 changes made one public field at a time. The REPLACE-1 checks require a Pure predecessor and test rejection with a Lock predecessor or no anchor. We also check signatures, stale predecessors and retention of the previous anchor for rebindings to unsafe signed states. These checks cover only the 14 benchmark keys and the tested inputs. They do not prove cryptographic security.

## Verify the cryptography and rebuild inputs

After checking the manifest, stay in the extracted evidence directory. Install the locked Node dependencies in the checkout, including snarkjs 0.7.5. These checks regenerate the semantic and route files.

    $study = Join-Path $Repo 'experiments/tum_replacement'
    $env:ZKFW_SOURCE = "$Repo/circom"
    $env:ZKFW_NODE_MODULES = "$Repo/node_modules"
    python -B "$study/semantics.py" $Repo
    if ($LASTEXITCODE) { throw 'semantic check failed' }
    foreach ($n in '256','1024') {
      $env:N=$n
      node --no-addons --require "$study/offline.cjs" "$study/check.cjs"
      if ($LASTEXITCODE) { throw 'proof check failed' }
    }
    python -B "$study/summarize.py"

The checker rebuilds the inputs directly from cases.json and compares their digests. It needs no saved witnesses. For a second verifier, build the Go program in experiments/histories/srs with "go build -o verify.exe ./verify" and invoke it on the absolute path of the extracted proofs folder.

For fresh measurements, provide an empty destination path that does not yet exist, the repository, Circom 2.2.3, Node.js 24.21.0, and the Go toolchain for experiments/histories/srs. Install the locked dependencies locally first. The replay script builds all 14 profiles and generates fresh local test keys.

    ./experiments/tum_replacement/rerun.ps1 -Repo $Repo -Compiler $Compiler -Destination $NewFolder -Evidence ../tum-inputs/bench_cases.json

The original experiment reused compiled profiles when available. All timings exclude setup. Fresh keys, proofs and measurements will differ. Use a new destination for each complete run. The source includes reproducible research-only signing material and no operational keys, proving keys or private circuit inputs.

## Data source and license

Chair for Network Architectures and Services, Technical University of Munich, net-network, IPv4 firewall snapshots, https://github.com/diekmann/net-network at 0fb55c5258a2966eb2f818471def853b43356ebb. The two June 2016 subchains are derived from that source under CC BY-NC-SA 3.0 Unported (TUM_LICENSE.txt). The same license applies to the derived data. See [attribution](../tum/#attribution). Projection maps verdicts to ALLOW or DENY, expands port lists in order and evaluates new TCP/UDP traffic at subchain entry as described in Appendix G.1. Compliance is scoped to the selected policy. Behavior elsewhere can change. The optional command "python -B prepare.py <path-to-TUM_ACL_Evidence.zip>" checks the source archive and compares the two normalized tables with cases.json.
