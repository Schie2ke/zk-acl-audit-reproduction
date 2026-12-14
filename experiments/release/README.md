# Full evidence verification

This checkout provides the verification and table-reconstruction code. The six evidence ZIP packages are attached to [Release v1.0.0](https://github.com/Schie2ke/zk-acl-audit-reproduction/releases/tag/v1.0.0). The [public TUM workflow](../../#rebuild-the-tum-inputs) can rebuild normalized inputs and generate fresh proofs without the archives, while recomputing the **original timing cells** uses the archived logs.

Download the six ZIPs into a folder outside this repository (for example, `../evidence`). The [verifier](verify.py) checks each archive's SHA-256 digest before reading any record.

| Evidence archive | Proof records | Scope |
| --- | ---: | --- |
| `ACL_Audit_Evidence.zip` | 6,508 | Fixed-occupancy scaling, 100-update histories and 32-slot MoJ replays |
| `ACL_Capacity_Evidence.zip` | 1,840 | MoJ paired edit capacity |
| `ACL_Tor_Long_Evidence.zip` | 9,306 | January Tor histories (including the nested stable-slot archive once) |
| `TUM_ACL_Evidence.zip` | 108 | TUM original tables, single restrictions and coverage census |
| `TUM753_Evidence.zip` | 202 | Two-deny controlled updates on 753 entries |
| `TUM_Replacement_Evidence.zip` | 362 | Three rounds on the 244- and 753-entry bases |
| **Total** | **18,326** | Includes warm-ups and controls where retained |

The [two Section 6.4 batches](../../docs/history.md#section-64) (45 MoJ timing proofs and 12 multi-policy proofs) and the [public Table S7 package](../table_s7/) (16 proofs) are bundled directly in this repository and verified by `python -B verify_all.py --public`.

## Commands

Use Python 3.12+ with assertions enabled from the repository root. Do not unpack archives inside the checkout.

```sh
python -B verify_all.py ../evidence --records-only
python -B verify_all.py ../evidence --out ../recomputed-tables
python -B verify_all.py ../evidence --records-only --pairings
```

- `--records-only` checks archive digests, record counts, proof structure and public-vector lengths, and reports distinct serialized proof triples.
- `--out <dir>` also reconstructs all archived paper tables and writes the resulting CSVs to a new directory outside the checkout.
- `--pairings` requires Go and the module files in [histories/srs](../histories/srs/). [pairings.go](pairings.go) verifies each Groth16 proof against its archived verification key and tests a perturbation of the **first** public signal, failing on any invalid original proof, unexpected count or accepted perturbation.

To run pairing verification and table reconstruction together:

```sh
python -B verify_all.py ../evidence --out ../verified-tables --pairings
```

Table S8 uses the fixed-occupancy results in `capacity/results/`, and Table S14 uses the MoJ batch-size comparisons in `moj_capacity/results/` (both relative to `--out`).

For the two-base TUM study, [check.cjs](../tum_replacement/check.cjs) runs field-by-field checks (see [tum_replacement](../tum_replacement/)). For the 753-entry two-deny trace, see [tum753](../tum753/).
