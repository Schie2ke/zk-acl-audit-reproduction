"""Recompute Tables 6, S19 and S20 offline from measured trials and search logs."""
import argparse
import csv
import sys
import io
import zipfile
import math
from collections import Counter
from pathlib import Path
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release.verify import authenticate_file


def check_archive(path):
    authenticate_file(path, "TUM_ACL_Evidence.zip")


def read(name):
    with io.TextIOWrapper(archive.open(name), encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def timings():
    inventory = {r["id"]: r for r in read("inventory.csv")}
    probes = read("cross/by_table.csv")
    assert len(inventory) == len(probes) == 198
    assert len({r["sha256"] for r in inventory.values()}) == 76
    assert sum(int(r["probes"]) for r in probes) == 342821
    assert all(r["mismatches"] == "0" for r in probes)
    selected = read("selection.csv")
    static = read("bench/static/static.csv")
    updates = read("bench/update.csv")
    assert (len(selected), len(static), len(updates)) == (6, 18, 54)
    for r in static + updates:
        components = sum(float(r[k + "_ms"]) for k in ("witness", "prove", "verify"))
        assert math.isclose(components, float(r["crypto_ms"]), abs_tol=1e-6)
    for r in updates:
        assert r["edited_risk_after"] == "False" and r["risks_before"] == r["risks_after"]
    expected = {r["case"]: r for r in read("performance.csv")}
    costs, breakdown = [], []
    ordered = sorted(selected, key=lambda r: (r["kind"] != "service", int(r["N"])))
    for case in ordered:
        key = case["id"]
        chain = inventory[case["acl"]]
        source = int(chain["new_ipv4"]) - int(chain["empty_interval"])
        assert int(expected[key]["valid_ipv4"]) == source
        assert case["active"] == chain["n"] == expected[key]["rules"]
        original = [r for r in static if r["id"] == key]
        assert sorted(int(r["trial"]) for r in original) == [1, 2, 3]
        paired = {(r["k"], int(r["trial"])): float(r["crypto_ms"])
                  for r in updates if r["id"] == key}
        assert len(paired) == 9
        def values(k):
            return [paired[k, trial] for trial in (1, 2, 3)]
        def gain(k):
            return median(a / b for a, b in zip(values("pure"), values(k)))
        times = [float(r["crypto_ms"]) for r in original]
        ms = [median(times)] + [median(values(k)) for k in ("pure", "freeze", "lock")]
        ratios = [gain("freeze"), gain("lock")]
        for name, actual in zip(("static_ms", "full_ms", "freeze_ms", "lock_ms",
                                "freeze_gain", "lock_gain"), ms + ratios):
            assert math.isclose(actual, float(expected[key][name]), abs_tol=1e-6), (key, name)
        costs.append([key, case["active"], case["N"], case["risk"],
                      *(f"{t / 1000:.3f}" for t in ms[:2]), *(f"{t:.1f}" for t in ms[2:]),
                      *(f"{x:.2f}" for x in ratios)])
        components = [median(float(r[k + "_ms"]) for r in original)
                      for k in ("witness", "prove", "verify")]
        breakdown.append([chain["chain"], source, case["active"], case["risk"],
                          *(f"{t:.1f}" for t in components),
                          f"{min(times)/1000:.3f}", f"{max(times)/1000:.3f}"])
    return costs, breakdown


def geometry(folder, expected):
    unique = read(folder + "/unique.csv")
    cases = {r["pair_sha256"]: r for r in unique if r["status"] == "safe_with_risk"}
    geometric = {r["pair_sha256"]: r for r in read(folder + "/direct_geometry.csv")}
    assert cases.keys() == geometric.keys()
    for key, r in cases.items():
        g = geometric[key]
        split = int(g["one_split_required"])
        assert int(r["risk"]) == int(g["risk"]) == int(g["single_deny"]) + split
        assert split == int(g["dst_only"]) and int(g["deeper_required"]) == 0
        assert (r["b0_verified"] == "1") == (split == 0)
        assert r["b0_status"] == ("PROVEN_NO_CERT_AT_DEPTH_B" if split else "CERTIFIED")
        assert all(r[f"b{b}_verified"] == "1" for b in (1, 2, 3))
        if split:
            assert r["table"].endswith("_filter_109")
    assert (len(cases), sum(int(r["risk"]) for r in cases.values()),
            sum(int(g["one_split_required"]) for g in geometric.values())) == expected
    return unique


def coverage():
    derived = geometry("cov/results", (952, 2896, 442))
    host_success = geometry("grid", (240, 2064, 688))
    assert len(derived) == len({r["pair_sha256"] for r in derived}) == 2885
    grid = read("grid/grid.csv")
    assert len(grid) == 53328
    hosts = {}
    for r in grid:
        # The enumerator hashes a single box. The search log hashes a list of boxes.
        result = (r["family"][-1], r["status"], r["min_b"])
        assert hosts.setdefault(r["pair"], result) == result
    assert len(hosts) == 31008
    assert Counter((w, b) for w, s, b in hosts.values() if s == "safe_with_risk") == Counter(
        (r["family"][-1], r["min_success_b"]) for r in host_success)
    rows = []
    for kind in ("fixed", "one_host", "adjacent_hosts", "deny", "hull",
                 "intersection", "intersection_hull"):
        if kind in ("one_host", "adjacent_hosts"):
            width = "1" if kind == "one_host" else "2"
            pairs = [(s, b) for w, s, b in hosts.values() if w == width]
        else:
            pairs = [(r["status"], r["min_success_b"]) for r in derived if r["family"] == kind]
        status = Counter(s for s, b in pairs)
        eligible = [int(b) for s, b in pairs if s == "safe_with_risk"]
        assert len(pairs) == status["violating"] + status["no_risk"] + len(eligible)
        assert all(b in (0, 1) for b in eligible)
        rows.append([kind, len(pairs), status["violating"], status["no_risk"], len(eligible),
                     eligible.count(0) if eligible else "", len(eligible) if eligible else ""])
    assert sum(r[4] for r in rows[3:]) == 952 and sum(r[5] for r in rows[3:]) == 758
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path, help="path to TUM_ACL_Evidence.zip")
    parser.add_argument("--out", type=Path, help="new directory for the three CSV files")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run with assertions enabled")
    global archive
    check_archive(args.evidence)
    with zipfile.ZipFile(args.evidence) as archive:
        costs, breakdown = timings()
        counts = coverage()
    tables = [
        ("table_6", "case entries slots risks original_s full_s freeze_ms lock_ms full_over_freeze full_over_lock", costs),
        ("table_s19", "chain source entries risks witness_ms prove_ms verify_ms min_s max_s", breakdown),
        ("table_s20", "kind pairs unsafe safe_no_risk eligible b0 b1", counts),
    ]
    if args.out:
        args.out.mkdir(parents=True)
    for name, header, rows in tables:
        print(name, header)
        for row in rows:
            print(*row)
        if args.out:
            with (args.out / (name + ".csv")).open("w", newline="", encoding="utf-8") as f:
                csv.writer(f).writerows([header.split(), *rows])


if __name__ == "__main__":
    main()
