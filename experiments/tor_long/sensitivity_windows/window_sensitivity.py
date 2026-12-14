"""Four-step windows on fixed, already-routed histories. No timing estimates."""
from __future__ import annotations
from collections import Counter, defaultdict
from pathlib import Path
from statistics import mean
import csv
import hashlib
import sys

if not __debug__:
    raise SystemExit("Re-run without Python -O. The checks are part of the experiment.")
HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "summary"
OUT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else HERE
OUT.mkdir(parents=True, exist_ok=True)
WIDTH = 4
N = 32
BLOCK_STARTS = range(1, N+1, WIDTH)
ROUTE = {
    ("pure", "lock"): "A",     # Freeze full, Lock light
    ("pure", "ckpt"): "F",     # both full
    ("freeze", "lock"): "L",   # both light
}

def read_csv(name):
    path = SRC / name
    print(name, hashlib.sha256(path.read_bytes()).hexdigest())
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))

def write_csv(name, rows):
    with (OUT / name).open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)

frame = {int(r["case"]):r for r in read_csv("frame.csv")}
linked = defaultdict(dict)
for r in read_csv("layout_paths.csv"):
    if r["mode"] != "stable":
        continue
    run, step = int(r["run"]), int(r["step"])
    assert step not in linked[run]
    linked[run][step] = r
assert sum(map(len, linked.values())) == 7946
assert len(linked) == 353
assert all(sorted(g) == list(range(1, len(g)+1)) for g in linked.values())
assert set(frame) == {run for run,g in linked.items() if len(g) >= N}
assert len(frame) == 83
assert len({r["identity"] for r in frame.values()}) == 43
assert Counter(r["month"] for r in frame.values()) == {"2024-01":42, "2025-01":40, "2026-01":1}

# Rebuild codes from actual route pairs independently of frame.csv.
codes = {}
for run, meta in frame.items():
    seq = linked[run]
    assert int(meta["available_updates"]) == len(seq)
    assert all(r["group"] == meta["identity"] and r["month"] == meta["month"] for r in seq.values())
    code = "".join(ROUTE[seq[j]["freeze"], seq[j]["lock"]] for j in range(1, N+1))
    assert all((seq[j]["freeze"] == "pure" and seq[j]["lock"] == "ckpt")
               == (int(seq[j]["edits"]) > 4) for j in range(1, N+1))
    assert code == meta["code"]
    codes[run] = code
assert len(set(codes.values())) == 5
assert Counter("".join(codes.values())) == dict(A=1294,F=42,L=1320)

def aggregate(start, runs, scope):
    windows = {i:codes[i][start-1:start-1+WIDTH] for i in runs}
    assert all(len(s) == WIDTH for s in windows.values())
    total = WIDTH*len(windows)
    c = Counter("".join(windows.values()))
    a_hist = Counter(s.count("A") for s in windows.values())
    assert c["A"] + c["F"] + c["L"] == total
    assert sum(k*v for k,v in a_hist.items()) == c["A"]
    # Independent check by event counts, without slicing route strings.
    direct = Counter((linked[i][j]["freeze"], linked[i][j]["lock"])
                     for i in runs for j in range(start, start+WIDTH))
    assert all(c[s] == direct[pair] for pair,s in ROUTE.items())
    def balanced(key):
        groups = defaultdict(list)
        for i,s in windows.items():
            groups[frame[i][key]].append(s.count("A")/WIDTH)
        return round(mean(mean(g) for g in groups.values())*100, 4)
    picks = sum("A" in s for s in windows.values())
    assert picks == len(runs)-a_hist[0]
    return dict(scope=scope, start=start, end=start+WIDTH-1, segments=len(runs),
                identities=len({frame[i]["identity"] for i in runs}),
                steps=total, avoided=c["A"], both_full=c["F"], both_light=c["L"],
                avoided_pct=round(100*c["A"]/total,4),
                identity_equal_avoided_pct=balanced("identity"),
                path_equal_avoided_pct=balanced("code"),
                rule_lock=picks, rule_freeze=len(runs)-picks,
                changed_vs_first=sum(("A" in s)!=("A" in codes[i][:WIDTH]) for i,s in windows.items()),
                **{f"segments_with_{k}_avoided":a_hist[k] for k in range(WIDTH+1)})

windows_all = [aggregate(j,list(frame),"all") for j in range(1,N-WIDTH+2)]
windows_blocks = [r for r in windows_all if r["start"] in BLOCK_STARTS]
windows_by_month = [aggregate(j,[i for i,m in frame.items() if m["month"]==month],month)
                    for month in sorted({m["month"] for m in frame.values()})
                    for j in range(1,N-WIDTH+2)]
assert len(windows_all) == 29 and len(windows_blocks) == 8 and len(windows_by_month)==87
for field, expected in [("avoided",1294),("both_full",42),("both_light",1320),("steps",2656)]:
    assert sum(r[field] for r in windows_blocks)==expected
for r in windows_all:
    monthrows = [a for a in windows_by_month if a["start"]==r["start"]]
    for k in ("avoided","both_full","both_light","segments","steps","rule_lock","changed_vs_first"):
        assert sum(a[k] for a in monthrows)==r[k]

segments=[]
for run in sorted(frame):
    r=frame[run];s=codes[run]
    counts=[s[j:j+WIDTH].count("A") for j in range(N-WIDTH+1)]
    blocks=counts[::WIDTH]
    none=[j+1 for j,k in enumerate(counts) if k==0]
    segments.append(dict(run=run,month=r["month"],identity=r["identity"],stratum=r["stratum"],
                         path=s,min_avoided=min(counts),max_avoided=max(counts),
                         first_avoided=counts[0],first_both_full=s[:WIDTH].count("F"),
                         rule_changes_sliding=int(min(counts)==0<max(counts)),
                         rule_changes_blocks=int(min(blocks)==0<max(blocks)),
                         zero_avoided_starts=" ".join(map(str,none)),
                         **{f"avoided_start_{k+1}":n for k,n in enumerate(counts)}))
for j,r in enumerate(windows_all):
    assert sum(t[f"avoided_start_{j+1}"] for t in segments)==r["avoided"]
flips = [r for r in segments if r["rule_changes_sliding"]]
print("Heuristic switches, sliding", len(flips), Counter(r["month"]for r in flips))
print("Heuristic switches, disjoint", sum(t["rule_changes_blocks"] for t in segments))
print("Disjoint",[(r["start"],r["avoided"],r["both_full"],r["rule_lock"]) for r in windows_blocks])
for k in ("avoided","both_full","rule_lock","identity_equal_avoided_pct","path_equal_avoided_pct"):
    print(k, min(r[k] for r in windows_all),max(r[k] for r in windows_all))
write_csv("blocks.csv", windows_blocks)
write_csv("sliding.csv", windows_all)
write_csv("sliding_by_month.csv",windows_by_month)
write_csv("segments.csv",segments)
