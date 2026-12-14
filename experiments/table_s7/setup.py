"""Offline setup for sixteen Table S7 profiles. Run in a fresh working directory."""

import hashlib
import json
import os
import shutil
import subprocess as sp
from pathlib import Path

root = Path(os.environ["ROOT"])
lib = root / "circom"
for part in ["circuits", "circomlib"]:
    if not Path(part).exists():
        shutil.copytree(lib / part, part)
snark = Path(os.environ["ZKFW_NODE_MODULES"]) / "snarkjs"
assert json.loads((snark / "package.json").read_bytes())["version"] == "0.7.5"
assert "2.2.3" in sp.check_output([os.environ["CIRCOM_NATIVE"], "--version"], text=True)


def ident(n):
    q, b, k = (4, 0, 4) if n == 16 else (2, 2, 12 if n == 64 else 28)
    a = f"N{n}_Q{q}"
    out = {
        "pure_lookup": f"fw_full_pure_lookup_{a}_b{b}_K{k}",
        "ckpt_lookup": f"fw_full_ckpt_lookup_{a}_b{b}_K{k}",
        "strong": f"fw_delta_light_strong_{a}_k4",
        "light_freeze": f"fw_delta_light_freeze_{a}_k4",
    }
    if n != 16:
        out.update(
            cert=f"fw_delta_cert_{a}_k2_b2",
            cert_freeze=f"fw_delta_cert_freeze_{a}_k2_b2",
        )
    return out


profiles = [
    {"N": n, "mode": k, "circuit": v}
    for n in (16, 64, 256)
    for k, v in ident(n).items()
]
Path("profiles.json").write_text(json.dumps(profiles, indent=2))


def sha(p):
    with p.open("rb") as h:
        return hashlib.file_digest(h, "sha256").hexdigest()


for entry in profiles:
    n = entry["N"]
    c = entry["circuit"]
    d = Path("build") / c
    d.mkdir(parents=True, exist_ok=True)
    if (d / "ready.json").is_file():
        continue
    print(c, flush=True)
    src = Path("circuits") / (c + ".circom")
    r = d / (c + ".r1cs")
    w = d / (c + "_js") / (c + ".wasm")
    key = d / "bench.zkey"
    vk = d / "vk.json"
    with (d / "setup.log").open("wb") as log:

        def run(args):
            sp.run(args, stdout=log, stderr=sp.STDOUT, check=True)

        if not r.exists() or not w.exists():
            run(
                [
                    os.environ["CIRCOM_NATIVE"],
                    src,
                    "-l",
                    "circuits",
                    "-l",
                    "circomlib",
                    "--r1cs",
                    "--wasm",
                    "--O2",
                    "-o",
                    d,
                ]
            )
        run([Path("benchkey.exe").resolve(), "setup", r, key])
        run(
            [
                "node",
                "--require",
                "./threads.cjs",
                snark / "build/cli.cjs",
                "zkey",
                "export",
                "verificationkey",
                key,
                vk,
            ]
        )
    j = json.loads(vk.read_bytes())
    assert len(j["IC"]) == j["nPublic"] + 1
    assert (
        all(p[2] == "1" for p in j["IC"])
        and len({p[0] for p in j["IC"][1:]}) == j["nPublic"]
    )
    (d / "ready.json").write_text(
        json.dumps(
            {**entry, "sha256": {p.name: sha(p) for p in (r, w, key, vk)}}, indent=2
        )
    )
    print("ready", c, j["nPublic"], flush=True)
