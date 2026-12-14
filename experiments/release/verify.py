"""Verify paper archives offline. Pass --pairings to also check each Groth16 record."""
import argparse
import csv
import runpy
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
ROOT = EXP.parent
COUNTS = {
    "ACL_Audit_Evidence.zip": 6508,
    "ACL_Capacity_Evidence.zip": 1840,
    "ACL_Tor_Long_Evidence.zip": 9306,
    "TUM_ACL_Evidence.zip": 108,
    "TUM753_Evidence.zip": 202,
    "TUM_Replacement_Evidence.zip": 362,
}


DIGESTS = {
    "ACL_Audit_Evidence.zip": "49ff272fb5ee4f215cccb8f83d820196d8d115fa6455b4b4684e6a9f9b955f2f",
    "ACL_Capacity_Evidence.zip": "a0e2d9ee82256ff3e4ab4b7f7fe6984410be5317b9bd3262c8bdf2313c1386f7",
    "ACL_Tor_Long_Evidence.zip": "a8e1b69f0d67b60640afbd985e84b74fd4fd923a085feea4727362799c3321ee",
    "TUM_ACL_Evidence.zip": "589201c5160d566f323c9508a90f930be175fccc56093baa8010c330b35dab3f",
    "TUM753_Evidence.zip": "73d3f9ac075c039b5b62b6cc39f8d58a42bb8d86b528b8d0097b2d4847f743cb",
    "TUM_Replacement_Evidence.zip": "a35acfa7a2fbd1d0cccf910c8614605a5ea24c18710253ae19e91060f15d0b8b"
}


SUBSETS = {
    "ACL_Audit_Evidence.zip": (
        "SHA256SUMS.txt", "acee838a8fdadef8e1538f4b3af5756ea34177dabae827a7825c8918d7e5086e"),
    "TUM_ACL_Evidence.zip": (
        "manifest.csv", "d96d58a029b235accfeff8af61436aace52c7481dcf65fd231d8032a208e280d"),
}


def check_recompressed_subset(path, label):
    # Pin member bytes even when a different compressor changes the ZIP digest.
    manifest, pinned = SUBSETS[label]
    with zipfile.ZipFile(path) as archive:
        if archive.getinfo(manifest).file_size > 2_000_000:
            raise ValueError("Oversized manifest")
        data = archive.read(manifest)
        if hashlib.sha256(data).hexdigest() != pinned:
            raise ValueError(f"Unexpected manifest in {label}")
        lines = data.decode("utf8").splitlines()
        if manifest == "manifest.csv":
            entries = [(row["sha256"], row["file"]) for row in csv.DictReader(lines)]
        else:
            entries = [line.split("  ", 1) for line in lines]
        if sorted(archive.namelist()) != sorted([manifest] + [n for _, n in entries]):
            raise ValueError(f"Unexpected archive members in {label}")
        for digest, name in entries:
            with archive.open(name) as member:
                if hashlib.file_digest(member, "sha256").hexdigest() != digest:
                    raise ValueError(f"Unexpected data for {name}")


def authenticate_file(path, name):
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual == DIGESTS[name]:
        return
    if name in SUBSETS:
        check_recompressed_subset(path, name)
    else:
        raise ValueError(f"Unexpected archive digest for {name}")


def authenticate(directory):
    assert list(DIGESTS) == list(COUNTS)
    paths = []
    for name in DIGESTS:
        path = directory / name
        authenticate_file(path, name)
        paths.append(path)
    return paths


def records(archive, label):
    names = archive.namelist()
    assert len(names) == len(set(names))
    keys = {}
    for name in names:
        if name == "prior/ACL_Stable_Slots_Evidence.zip":
            with zipfile.ZipFile(io.BytesIO(archive.read(name))) as inner:
                yield from records(inner, name)
            continue
        leaf = name.split("/")[-1]
        # Select only the proof records under the published studies.
        if label == "ACL_Audit_Evidence.zip" and not name.startswith(
            ("capacity/run/", "histories/proofs/", "moj/evidence/", "moj/fullpipe/")
        ):
            continue
        if not (leaf.startswith("step") and leaf.endswith(".json")):
            continue
        entry = json.loads(archive.read(name))
        vk = name.rsplit("/", 1)[0] + "/vk.json"
        if vk not in keys:
            keys[vk] = json.loads(archive.read(vk))
        key = keys[vk]
        assert key["protocol"] == entry["proof"]["protocol"] == "groth16"
        assert key["curve"] == "bn128" and len(entry["publicSignals"]) == key["nPublic"]
        yield {"Name": label + "/" + name, "VK": key,
               "Group": label,
               "Record": {k: entry[k] for k in ("proof", "publicSignals")}}


def check_records(paths, pairings):
    process = None
    seen = set()
    if pairings:
        report = tempfile.TemporaryFile()
        process = subprocess.Popen(["go", "run", str(HERE / "pairings.go")],
                                   cwd=EXP / "histories/srs", stdin=subprocess.PIPE, stdout=report)
    try:
        for path in paths:
            count = 0
            with zipfile.ZipFile(path) as archive:
                for item in records(archive, path.name):
                    p = item["Record"]["proof"]
                    h = hashlib.sha256(json.dumps([p[k] for k in ("pi_a", "pi_b", "pi_c")]).encode()).digest()
                    seen.add(h)
                    if process:
                        process.stdin.write(json.dumps(item, separators=(",", ":")).encode() + b"\n")
                    count += 1
            assert count == COUNTS[path.name], (path, count)
            print(f"{path.name}  {count:,} records", flush=True)
        print(f"{sum(COUNTS.values()):,} records, {len(seen):,} distinct proof triples", flush=True)
    finally:
        if process:
            try:
                process.stdin.close()
            finally:
                rc = process.wait()
                report.seek(0)
                result = report.read()
                report.close()
                if rc:
                    raise RuntimeError(f"Go verification failed (exit {rc})")
    if not pairings:
        return 0
    counters = json.loads(result)
    assert counters["Total"] == sum(COUNTS.values())
    for group in sorted(counters["Exceptions"]):
        print("WARNING changed public input accepted", group, counters["Exceptions"][group])
    print("Original pairings accepted", counters["Total"])
    print("Changed first public signal rejected", counters["Total"] - counters["Failures"])
    print("Changed first public signal ACCEPTED", counters["Failures"])
    return counters["Failures"]


def run(script, *args, cwd=ROOT):
    subprocess.run([sys.executable, "-B", "-X", "utf8", str(script), *map(str, args)],
                   cwd=cwd, check=True)


def tables(paths, work):
    shared, capacity, tor, tum, controlled, updates = paths
    with zipfile.ZipFile(shared) as archive:
        calculate = runpy.run_path(str(EXP / "moj/paper_tables.py"))["calculate"]
        values = calculate(lambda name: archive.read("moj/" + name).decode("utf-8-sig"))
        for key, rows in values.items():
            name = key.replace(" ", "_") + ".csv"
            original = archive.read("paper_tables/" + name).decode("utf-8-sig")
            assert rows == list(csv.reader(io.StringIO(original))), key
            output = work / "moj" / ("S9.csv" if key == "11" else name)
            output.parent.mkdir(exist_ok=True)
            with output.open("w", encoding="utf8", newline="") as stream:
                csv.writer(stream).writerows(rows)
        for study, program in [("capacity", "summarize.py"), ("histories", "summary.py")]:
            folder = work / study
            for name in archive.namelist():
                if (name.startswith(study + "/") and name.endswith(".json")) or name.startswith("histories/results/envelope_"):
                    archive.extract(name, work)
            shutil.copyfile(EXP / study / program, folder / program)
            run(folder / program, cwd=folder)
            outputs = list((folder / "results").glob("*.csv"))
            assert outputs
            for result in outputs:
                relative = result.relative_to(work).as_posix()
                assert result.read_bytes().splitlines() == archive.read(relative).splitlines(), relative
    print("Recomputed MoJ, single-edit scaling and 100-update histories.", flush=True)
    run(EXP / "tor_long/paper.py", tor, "--out", work / "tor")
    run(EXP / "tum/paper.py", tum, "--out", work / "tum")
    cap = work / "moj_capacity"
    cap.mkdir()
    with zipfile.ZipFile(capacity) as z:
        for name in ["data/cases.json", "evidence/raw.jsonl"]:
            z.extract(name, cap)
        run(EXP / "moj_capacity/summarize.py", cwd=cap)
        for name in ["paired_summary", "paired_acl", "paired_trials", "route_costs"]:
            rel = f"results/{name}.csv"
            assert (cap / rel).read_bytes().splitlines() == z.read(rel).splitlines(), rel
    scenario = work / "tum753"
    scenario.mkdir()
    with zipfile.ZipFile(controlled) as z:
        for name in z.namelist():
            if name.endswith((".json", ".csv")) and name != "manifest.csv":
                z.extract(name, scenario)
        run(EXP / "tum753/semantics.py", ROOT, cwd=scenario)
        run(EXP / "tum753/summarize.py", cwd=scenario)
        for name in ("semantics.csv", "boundaries.csv", "comparisons.csv", "per_step.csv", "paths.csv"):
            assert (scenario / name).read_bytes() == z.read(name), name
    pair = work / "tum_replacement"
    pair.mkdir()
    code = EXP / "tum_replacement"
    with zipfile.ZipFile(updates) as z:
        # The pinned manifest covers the archive's scripts too. Only run checkout code.
        z.extractall(pair)
        run(code / "prepare.py", tum, cwd=pair)
        run(code / "summarize.py", cwd=pair)
        run(code / "audit.py", cwd=pair)
        run(code / "semantics.py", ROOT, cwd=pair)
        for name in ("semantics_256.csv", "semantics_1024.csv"):
            assert (pair / name).read_bytes().splitlines() == z.read(name).splitlines(), name
    print("Recomputed both TUM controlled-edit studies and the paired summaries.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Folder with the six local ZIP files")
    parser.add_argument("--pairings", action="store_true", help="Run the Go BN254 verifier")
    parser.add_argument("--records-only", action="store_true", help="Skip table recomputation")
    parser.add_argument("--out", type=Path, help="New output directory outside the repository")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run without -O or PYTHONOPTIMIZE")
    if args.out and (args.records_only or args.out.exists() or args.out.resolve().is_relative_to(ROOT)):
        parser.error("--out requires table recomputation and a new directory outside the checkout")
    paths = authenticate(args.directory.resolve())
    failures = check_records(paths, args.pairings)
    if not args.records_only:
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            tables(paths, work)
            if args.out:
                for csvfile in work.rglob("*.csv"):
                    target = args.out / csvfile.relative_to(work)
                    target.parent.mkdir(exist_ok=True, parents=True)
                    shutil.copyfile(csvfile, target)
    if failures:
        print("FAIL public-input control. See experiments/release/README.md.", file=sys.stderr)
        sys.exit(2)
    print("PASS with pairings" if args.pairings else "PASS without pairings")


if __name__ == "__main__":
    main()
