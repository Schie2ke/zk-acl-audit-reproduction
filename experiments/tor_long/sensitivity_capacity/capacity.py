"""Descriptive slot-capacity sensitivity and fixed-k=4 proof paths. Python 3.10+, stdlib."""
import csv
from collections import Counter, defaultdict
from pathlib import Path
from itertools import combinations
from hashlib import sha256

assert __debug__, "Run Python without -O."
HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "summary"
NAMES = ("FULL-PURE", "Freeze", "Freeze-Replace", "Lock", "Hybrid-FL")
COLS = ("freeze", "replace", "lock", "hybrid")
REASONS = ("F_reason", "R_reason", "L_reason", "H_reason")
FULL = frozenset(["pure", "ckpt"])
LIMIT = "BATCH_EXCEEDS_K_MAX"

def read(name):
    with (SRC / name).open(encoding="utf-8-sig", newline="") as file:
        return [r for r in csv.DictReader(file) if r["mode"] == "stable"]

def save(name, rows):
    with (HERE / (name + ".csv")).open("w", encoding="utf-8-sig", newline="") as file:
        w = csv.DictWriter(file, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)

def key(r):
    return tuple(int(r[c]) for c in ("run", "step", "event"))

def methods(r):
    # Full baseline by definition; other paths come from the four builders.
    return ("pure",) + tuple(r[c] for c in COLS)

def reasons(r):
    return ("BASELINE_FULL",) + tuple(r[c] for c in REASONS)

def join():
    layouts, builds = read("layout_paths.csv"), read("runs.csv")
    assert len(layouts) == len(builds) == len(set(key(r) for r in layouts)) == 7946
    assert len(set(int(r["event"]) for r in layouts)) == len(set(key(r) for r in builds)) == 7946
    bykey = {key(r): r for r in builds}
    grouped = defaultdict(list)
    for r in sorted(layouts, key=key):
        q = bykey[key(r)]
        assert all(q[k] == r[k] for k in ("edits",) + COLS)
        r.update({k:q[k] for k in REASONS})
        for k in ("before", "after", "minimum", "lcs", "edits", "step", "run"):
            r[k] = int(r[k])
        assert 0 <= r["lcs"] <= min(r["before"], r["after"])
        assert r["edits"] == r["minimum"] == max(r["before"], r["after"]) - r["lcs"]
        assert 1 <= r["edits"] <= 32
        for m,reason in zip(methods(r)[1:],reasons(r)[1:]):
            assert (m in FULL) == bool(reason)
            assert (reason == LIMIT) == (r["edits"] > 4)
        assert r["freeze"] in ("pure", "freeze")
        assert r["replace"] in ("pure", "freeze", "replace")
        assert r["lock"] in ("ckpt", "lock")
        assert r["hybrid"] in ("ckpt", "lock", "freeze")
        assert (r["lock"] in FULL) == (r["hybrid"] in FULL)
        assert r["L_reason"] == r["H_reason"]
        assert r["hybrid"] == ("freeze" if r["freeze"] == "freeze" else r["lock"])
        if r["replace"] != r["freeze"]:
            assert r["replace"] == "replace" and r["freeze"] == "pure" and r["lock"] == "ckpt"
        grouped[r["run"]].append(r)
    for g in grouped.values():
        assert [(r["month"], r["group"], r["step"]) for r in g] == [
            (g[0]["month"], g[0]["group"], j+1) for j in range(len(g))]
    assert len(grouped)==353
    all_rows = [r for g in grouped.values() for r in g]
    long_rows = [r for g in grouped.values() if len(g)>=32 for r in g[:32]]
    assert len(long_rows)==83*32 and len({r["group"] for r in long_rows})==43
    return [("eligible",all_rows),("long32",long_rows)]

def measure():
    sensitivity, joint, causes, pairs, counts = [], [], [], [], []
    for cohort, cohortrows in join():
        for m in ["all"]+sorted(set(r["month"] for r in cohortrows)):
            rows = [r for r in cohortrows if m=="all" or r["month"]==m]
            n = len(rows)
            meta = dict(cohort=cohort, month=m,segments=len({r["run"] for r in rows}),
                        identities=len({r["group"] for r in rows}), updates=n)
            hist = Counter(r["edits"] for r in rows)
            for k,c in sorted(hist.items()):
                counts.append(dict(**meta, changed_slots=k,updates_at_size=c))
            for k in [1,2,4,8,16]:
                within = sum(c for nslots,c in hist.items() if nslots<=k)
                exceed = sum(r["minimum"]>k for r in rows)
                assert exceed==n-within
                sensitivity.append(dict(**meta, capacity=k,within=within,exceed=exceed,
                     within_pct=round(100*within/n,4),exceed_pct=round(100*exceed/n,4),
                     newly_within_vs_4=sum(4<r["edits"]<=k for r in rows),
                     newly_over_vs_4=sum(k<r["edits"]<=4 for r in rows),
                     lower_bound_over=exceed,
                     segments_with_any_excess=len({r["run"] for r in rows if r["edits"]>k})))
            routes = Counter(methods(r) for r in rows)
            assert sum(routes.values()) == n
            for signature,c in sorted(routes.items()):
                joint.append(dict(**meta,**dict(zip(NAMES,signature)),events=c))
            for j,method in enumerate(NAMES):
                accounting=Counter((methods(r)[j],reasons(r)[j]) for r in rows)
                for (route,why),c in sorted(accounting.items()):
                    causes.append(dict(**meta,method=method,route=route,is_full=int(route in FULL),
                                     reason=why or "INCREMENTAL",events=c))
            for a,b in combinations(range(5),2):
                cr=Counter((methods(r)[a] in FULL, methods(r)[b] in FULL) for r in rows)
                assert sum(cr.values())==n
                pairs.append(dict(**meta,method_a=NAMES[a],method_b=NAMES[b],both_full=cr[True,True],
                      only_a_full=cr[True,False],only_b_full=cr[False,True],neither_full=cr[False,False],
                      identical_circuit=sum(methods(r)[a]==methods(r)[b] for r in rows)))
            if m=="all":print(cohort,meta,dict(routes))
    save("capacity",sensitivity)
    save("routes_k4",joint)
    save("reasons_k4",causes)
    save("pairs_k4",pairs)
    save("edit_histogram",counts)
    save("input_checksums",[dict(source="summary/"+n,sha256=sha256((SRC/n).read_bytes()).hexdigest())
                            for n in ("layout_paths.csv","runs.csv")])

if __name__=="__main__":
    measure()
