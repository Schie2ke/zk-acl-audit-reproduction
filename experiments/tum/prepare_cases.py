"""Rebuild the six normalized inputs directly from the pinned public TUM checkout."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("source", type=Path, help="Local net-network checkout")
    cli.add_argument("output", type=Path, help="New working directory outside both checkouts")
    args = cli.parse_args()
    source = args.source.resolve(strict=True)
    out = args.output.resolve()
    if not __debug__ or out.is_relative_to(source) or out.is_relative_to(ROOT):
        cli.error("Enable assertions and choose an output path outside both checkouts.")
    out.mkdir(parents=True)
    for script, arg in [(HERE / "extract.py", source), (HERE / "choose.py", ROOT),
                        (ROOT / "experiments/tum_replacement/prepare.py", out / "bench_cases.json"),
                        (ROOT / "experiments/tum753/prepare.py", out / "bench_cases.json")]:
        subprocess.run([sys.executable, "-B", "-X", "utf8", str(script), str(arg)], cwd=out, check=True)
    print(out / "bench_cases.json")


if __name__ == "__main__":
    main()
