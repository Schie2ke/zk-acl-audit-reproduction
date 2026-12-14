"""Reconstruct Tables S16–S18 and the 198 points of Figure 7 offline."""
import argparse
import csv
import hashlib
import io
import zipfile
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


DIGEST = "a8e1b69f0d67b60640afbd985e84b74fd4fd923a085feea4727362799c3321ee"


def stage(evidence, work, study):
    """Copy only the inputs of the requested study from a local evidence archive."""
    with evidence.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != DIGEST:
            raise ValueError("expected the original ACL_Tor_Long_Evidence.zip")

    def copy(z, name, relative=None):
        out = work / (relative or name)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(z.read(name))

    with zipfile.ZipFile(evidence) as z:
        if study != "tables":
            for name in ("hashes.json", "data/build_digests.json", "data/input_check.json"):
                copy(z, name)
            copy(z, "source/design.json", "design.json")
        if study == "slots":
            with zipfile.ZipFile(io.BytesIO(z.read("prior/ACL_Stable_Slots_Evidence.zip"))) as prev:
                for name in ("plan.json", "source/routes.csv", "source/slot_diagnostic.csv",
                             "source/planned_routes.csv", "source/ranking.csv"):
                    copy(prev, name)
                copy(prev, "source/routes.csv", "summary/routes.csv")
        else:
            for name in z.namelist():
                if (name.startswith("summary/") and name.endswith(".csv")) or name in {
                    "design_long.json", "prior/raw.jsonl", "prior/trials.json", "prior/pairs.csv",
                    "prior/timed_paths.csv", "evidence/raw.jsonl", "evidence/plan.json"
                }:
                    copy(z, name)


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.reader(f))


def check(work, target, evidence):
    stage(evidence, work, "tables")
    result = work / "recomputed"
    for name in ("short.py", "long.py"):
        subprocess.run([sys.executable, "-B", "-X", "utf8", HERE / name, result],
                       check=True, cwd=work, stdout=subprocess.DEVNULL)
    expected = {s.name for s in (work / "summary").glob("*.csv")}
    expected -= {"frame.csv", "runs.csv", "layout_paths.csv"}
    assert expected == {s.name for s in result.glob("*.csv")}
    for name in sorted(expected):
        assert rows(result / name) == rows(work / "summary" / name), name
    assert len(rows(result / "long_curves.csv")) == 199
    layouts = rows(work / "summary" / "layout_paths.csv")
    assert len(layouts) == 7946 * 4 + 1
    edits = [(mode, sum(int(r[10]) > 4 for r in layouts[1:] if r[5] == mode))
             for mode in ("ordinal", "stable")]
    assert edits == [("ordinal", 6724), ("stable", 410)]
    print("Edits exceeding four slots:", edits)
    print(f"Recomputed {len(expected)} CSVs from 6,336 short and 2,970 long step timings.")
    for name in ("crossover", "long_final", "short_performance", "long_performance"):
        print(name)
        print((result / (name + ".csv")).read_text(encoding="utf-8").strip())
    if target:
        shutil.copytree(result, target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path, help="path to ACL_Tor_Long_Evidence.zip")
    parser.add_argument("--out", type=Path, help="new directory for verified CSVs")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run with assertions enabled")
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp), args.out, args.evidence)


if __name__ == "__main__":
    main()
