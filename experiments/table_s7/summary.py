import json
import statistics as st
from pathlib import Path


def read(p):
    return json.loads(Path(p).read_bytes())


def report(a):
    assert len(a) == 50 and min(a) > 0
    return f"{st.median(a):.3f} / {sorted(a)[47]:.3f}"


def pair(a):
    return f"{a['binary_bytes']:,} / {a['json_utf8_bytes']:,}"


samples = read("signed_baseline.json")
zs = read("sizes.json")
table = []
assert len({s["vkSha"] for s in zs}) == len(zs) == 16
assert sum(s["modificationsRejected"] for s in zs) == 94
for m in samples:
    n = m["N"]
    q = m["Q"]
    assert m["samples"] == 50 and m["warmups_excluded"] == 1 and m["verdict"]
    assert m["acl"]["binary_bytes"] == 3 + 30 * n
    paths = [a for a in zs if a["N"] == n]
    assert len(paths) == (4 if n == 16 else 6)
    for row in paths:
        d = Path("proofs") / row["circuit"]
        assert (
            row["binary"]
            == 403 + 32 * row["signals"]
            == (d / "package.bin").stat().st_size
        )
        assert row["json"] == (d / "step_0.json").stat().st_size
        assert row["signals"] == row["modificationsRejected"]
        assert row["verified"] and row["signed"]

    def rg(k, rows):
        vals = [a[k] for a in rows]
        return f"{min(vals):,}–{max(vals):,}"

    cells = [
        f"{n} / {q}",
        report(m["raw_issuance_ms"]),
        report(m["raw_verification_ms"]),
        pair(m["acl"]),
        pair(m["trusted_signer"]),
        rg("binary", paths) + " / " + rg("json", paths),
    ]
    table.append({"N": n, "cells": cells, "packages": len(paths)})
    print(cells)
Path("table.json").write_text(
    json.dumps(table, ensure_ascii=False, indent=2), encoding="utf8"
)
