"""Build public TUM edit plans and check exact semantics without generating keys or proofs."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
ROOT = EXP.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path, help="bench_cases.json from prepare_cases.py")
    parser.add_argument("out", type=Path, help="New working directory outside this checkout")
    args = parser.parse_args()
    out = args.out.resolve()
    source = args.cases.resolve(strict=True)
    if not __debug__ or out.is_relative_to(ROOT):
        parser.error("Enable assertions and choose a directory outside this checkout.")
    env = dict(os.environ, ZKFW_SOURCE=str(ROOT / "circom"))
    env.setdefault("ZKFW_NODE_MODULES", str(ROOT / "node_modules"))
    py = [sys.executable, "-B", "-X", "utf8"]
    offline = EXP / "tum_replacement/offline.cjs"
    out.mkdir(parents=True)
    for study, sizes in [("tum_replacement", (256, 1024)), ("tum753", (1024,))]:
        scripts = EXP / study
        dest = out / study
        dest.mkdir()
        subprocess.run([*py, scripts / "prepare.py", source], cwd=dest, check=True)
        for size in sizes:
            env["N"] = str(size)
            command = ["node", "--no-addons", "--require", str(offline), str(scripts / "plan.cjs")]
            with (dest / f"plan_{size}.log").open("wb") as log:
                subprocess.run(command, env=env, cwd=dest, stdout=log, check=True)
        subprocess.run([*py, scripts / "semantics.py", ROOT], cwd=dest, check=True)
    print("PASS: both controlled TUM studies, including their expected counterexamples.")
    print("This is a plaintext semantic check. It does not create or verify Groth16 proofs.")


if __name__ == "__main__":
    main()
