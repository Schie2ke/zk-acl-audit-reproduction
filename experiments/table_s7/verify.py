"""Verify the public Table S7 subset without any private archive or signing keys."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUNDLE = HERE / "Table_S7_Verification.zip"
DIGEST = "f5852fcee4246c9d900c424ca29639f3094fdd38b4c838548f11dcaaf7543b8e"
FILES = ("metadata.json", "package.bin", "signer.pem", "step_0.json", "vk.json")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(check, message):
    if not check:
        raise ValueError(message)


def unpack(work):
    require(sha(BUNDLE.read_bytes()) == DIGEST, "unexpected S7 bundle digest")
    with zipfile.ZipFile(BUNDLE) as z:
        profiles = json.loads(z.read("profiles.json"))
        require(
            Counter(p["N"] for p in profiles) == {16: 4, 64: 6, 256: 6},
            "profile counts",
        )
        names = {"profiles.json", "sizes.json", "table.json"}
        for p in profiles:
            c = p["circuit"]
            require(re.fullmatch(r"fw_[A-Za-z0-9_]+", c), "invalid circuit name")
            names.update(f"proofs/{c}/{f}" for f in FILES)
        require(
            len(names) == 83 and sorted(names | {"SHA256SUMS"}) == sorted(z.namelist()),
            "unexpected or duplicate entries",
        )
        checksums = []
        for name in sorted(names):
            data = z.read(name)
            checksums.append(f"{sha(data)}  {name}\n")
            path = work / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(data)
        require(
            "".join(checksums).encode() == z.read("SHA256SUMS"), "checksum mismatch"
        )
    return profiles


def check_sizes(work, profiles):
    rows = json.loads((work / "sizes.json").read_bytes())
    table = json.loads((work / "table.json").read_bytes())
    require(
        len(rows) == len(profiles) and [t["N"] for t in table] == [16, 64, 256],
        "inventory",
    )
    for row, p in zip(rows, profiles, strict=True):
        c = p["circuit"]
        directory = work / "proofs" / c
        data = (directory / "step_0.json").read_bytes()
        count = len(json.loads(data)["publicSignals"])
        vk = json.loads((directory / "vk.json").read_bytes())
        require(all(row[k] == v for k, v in p.items()), c)
        require(row["signals"] == row["modificationsRejected"] == count, c)
        require(row["json"] == len(data) and row["packageSha"] == sha(data), c)
        require(row["vkSha"] == sha(json.dumps(vk, separators=(",", ":")).encode()), c)
        require(
            row["binary"]
            == (directory / "package.bin").stat().st_size
            == 403 + 32 * count,
            c,
        )
    for line in table:
        group = [r for r in rows if r["N"] == line["N"]]
        require(len(group) == line["packages"], "number of packages")
        ranges = []
        for key in ("binary", "json"):
            sizes = [r[key] for r in group]
            ranges.append(f"{min(sizes):,}–{max(sizes):,}")
        require(" / ".join(ranges) == line["cells"][-1], "Table S7 byte ranges")
        print(
            f"N={line['N']}: {len(group)} packages, {line['cells'][-1]} bytes (binary / JSON)."
        )
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cases",
        type=Path,
        help="also derive expected signals from prepared TUM inputs",
    )
    args = parser.parse_args()
    if not __debug__ or os.environ.get("PYTHONOPTIMIZE"):
        parser.error("enable Python assertions")
    with TemporaryDirectory(prefix="s7-") as tmp:
        work = Path(tmp)
        profiles = unpack(work)
        rows = check_sizes(work, profiles)
        published = json.loads((work / "table.json").read_bytes())
        (work / "signed_baseline.json").write_bytes((HERE / "signed_baseline.json").read_bytes())
        subprocess.run([sys.executable, "-B", HERE / "summary.py"], cwd=work, check=True)
        require(json.loads((work / "table.json").read_bytes()) == published,
                "Table S7 timing or size cells differ from the published table")
        subprocess.run(
            [sys.executable, "-B", HERE / "audit_packages.py"], cwd=work, check=True
        )
        subprocess.run(
            ["go", "run", "-mod=readonly", HERE / "verify_fields.go", work / "proofs"],
            cwd=ROOT / "experiments/histories/srs",
            check=True,
        )
        if args.cases:
            env = dict(os.environ, ROOT=str(ROOT), ZKFW_SOURCE=str(ROOT / "circom"))
            env.setdefault("ZKFW_NODE_MODULES", str(ROOT / "node_modules"))
            subprocess.run(
                [sys.executable, "-B", HERE / "fixtures.py", args.cases.resolve()],
                cwd=work,
                check=True,
                env=env,
            )
            subprocess.run(
                ["node", "--no-addons", HERE / "packages.cjs", "--check"],
                cwd=work,
                check=True,
                env=env,
            )
            require(
                json.loads((work / "sizes.json").read_bytes()) == rows,
                "recomputed S7 inventory",
            )
            print(
                "PASS: expected public inputs derived from TUM cases and checked with snarkjs."
            )
        print(
            "PASS: Table S7 public proofs and proof-message sizes. All timing and size cells reproduced."
        )


if __name__ == "__main__":
    main()
