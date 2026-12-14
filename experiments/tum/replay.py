"""Rebuild the offline projection, certificate studies and six benchmark inputs."""
from pathlib import Path
import argparse
import csv
import io
import zipfile
from paper import check_archive
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path, help="local net-network Git checkout")
    parser.add_argument("output", type=Path, help="new working directory outside the repository")
    parser.add_argument("--check", type=Path, help="compare with local TUM_ACL_Evidence.zip")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run with assertions enabled")
    corpus = args.corpus.resolve(strict=True)
    work = args.output.resolve()
    if work.is_relative_to(REPO) or work.is_relative_to(corpus):
        parser.error("choose a new directory outside both checkouts")
    work.mkdir(parents=True)
    shutil.copytree(HERE, work, dirs_exist_ok=True, ignore=shutil.ignore_patterns("reference", "__pycache__"))

    def run(*args):
        subprocess.run([sys.executable, "-B", "-X", "utf8", *args], cwd=work, check=True)

    run("extract.py", corpus)
    run("cross/check.py", "--tables", "tables.json", "--corpus", corpus, "--out", "cross")
    run("cov/cover.py", "--repo", REPO, "--input", "tables.json", "--out", "cov/results")
    run("cov/independent.py", "--input", "tables.json", "--out", "cov/results")
    run("cov/by_origin.py", "--out", "cov/results")
    run("grid.py", REPO)
    run("grid_check.py")
    run("choose.py", REPO)
    run("dispatch.py", corpus)

    print("Benchmark inputs:", work / "bench_cases.json")
    if not args.check:
        return
    check_archive(args.check)
    with zipfile.ZipFile(args.check) as archive:
        for name in ("inventory.csv", "source.csv", "selection.csv", "cross/by_table.csv",
                     "grid/grid.csv", "grid/grid_summary.csv", "grid/unique.csv",
                     "grid/direct_geometry.csv", "cov/results/by_origin.csv",
                     "cov/results/unique.csv", "cov/results/direct_geometry.csv"):
            with (work / name).open("r", encoding="utf-8-sig", newline="") as f:
                actual = list(csv.reader(f))
            with io.TextIOWrapper(archive.open(name), encoding="utf-8-sig", newline="") as f:
                if actual != list(csv.reader(f)):
                    raise ValueError(f"replay differs from reference in {name}")
        if (work / "bench_cases.json").read_bytes() != archive.read("bench_cases.json"):
            raise ValueError("benchmark inputs differ")
    print("Projection, certificate results and benchmark selection match the reference.")


if __name__ == "__main__":
    main()
