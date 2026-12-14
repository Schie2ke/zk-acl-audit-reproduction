"""Run smoke tests, --public for both public studies, --s7 for Table S7, or supply an archive directory."""
from pathlib import Path
import ast
import json
import runpy
import sys
import subprocess
import hashlib

ROOT = Path(__file__).resolve().parent
EXP = ROOT / "experiments"


def smoke():
    from run_checkpoint2 import run_suite1_oracle_crosscheck, run_suite2_regression_counterexamples
    for file in [*ROOT.glob("*.py"), *EXP.rglob("*.py"), *(ROOT / "moj_pilot").glob("*.py")]:
        ast.parse(file.read_text(encoding="utf-8-sig"), filename=str(file))
    run_suite1_oracle_crosscheck(num_trials=100, seed=101)
    result = run_suite2_regression_counterexamples()
    assert result["all_passed"]
    seed = runpy.run_path(str(EXP / "capacity/initial.py"))["build"]()
    assert len(seed["init_rules"]) == 256 and len(seed["forbidden_boxes"]) == 2
    for n in (256, 512, 1024, 2048):
        rows = json.loads((EXP / f"histories/seed/{n}.json").read_bytes())
        assert len(rows) == n
        assert sum(r["action"] != "DUMMY" for r in rows) == n * 7 // 16
    print(f"PASS: 100 oracle trials, {len(result['cases'])} regression cases and four capacity seeds.")
    print("No saved proof records or pairing checks were used.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled.")
    if len(sys.argv) == 1:
        smoke()
    elif sys.argv[1:] == ["--public"]:
        for line in (ROOT / "SHA256SUMS").read_text(encoding="utf8").splitlines():
            expected, name = line.split("  ", 1)
            if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != expected:
                raise SystemExit(f"Digest mismatch: {name}")
        smoke()
        subprocess.run(["node", str(EXP / "moj/check_section64.cjs")], check=True)
        subprocess.run([sys.executable, "-B", str(EXP / "table_s7/verify.py")], check=True)
        print("PASS: 73 public proofs and 397 rejected single-field changes.")
    elif sys.argv[1] == "--s7":
        del sys.argv[1]
        runpy.run_path(str(EXP / "table_s7/verify.py"), run_name="__main__")
    else:
        runpy.run_path(str(EXP / "release/verify.py"), run_name="__main__")
