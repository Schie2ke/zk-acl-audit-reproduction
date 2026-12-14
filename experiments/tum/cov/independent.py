"""Cross-check normalized tables and certificate CSV without importing the ACL project.

Recomputes compliance by intersecting each ALLOW with each prohibition,
then exactly subtracting the union of strictly preceding DENYs using
half-open 5D intervals. Protocol is a fifth integer axis with two values.
Checks depth 0 by direct containment and depth 1 by finding one cut between
a pair of covering DENYs. Verifies multiplicity, digests, and row counts.
"""
import argparse
import csv
import hashlib
import json
import struct
from collections import Counter
from pathlib import Path


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def box(v):
    p = {1: (0, 1), 2: (1, 2), 3: (0, 2)}[v[8]]
    return tuple((v[i], v[i+1]+1) for i in range(0, 8, 2)) + (p,)


def intersect(a, b):
    out = []
    for (lo, hi), (l, h) in zip(a, b):
        if hi <= l or h <= lo:
            return None
        out.append((max(lo,l), min(hi,h)))
    return tuple(out)


def minus(a, b):
    common = intersect(a, b)
    if common is None:
        yield a
        return
    residual = list(a)
    for axis in (3, 2, 1, 0, 4):
        lo, hi = residual[axis]
        left, right = common[axis]
        if lo < left:
            part = residual.copy()
            part[axis] = (lo, left)
            yield tuple(part)
        if hi > right:
            part = residual.copy()
            part[axis] = (right, hi)
            yield tuple(part)
        residual[axis] = common[axis]


def depth(risk, denies, split_stats=None):
    # 0: one DENY. 1: one split. 2: safe but needs further cuts.
    # 3: uncovered. Numbers 2/3 are categories, not depth estimates.
    prefixes = [lo for lo, _ in risk]
    suffixes = [hi for _, hi in risk]
    local = []
    for deny in denies:
        hit = intersect(risk, deny)
        if hit is None:
            continue
        if hit == risk:
            return 0
        local.append(hit)
        diff = [j for j, (a, b) in enumerate(zip(hit, risk)) if a != b]
        if len(diff) == 1:
            j = diff[0]
            lo, hi = hit[j]
            if lo == risk[j][0]:
                prefixes[j] = max(prefixes[j], hi)
            if hi == risk[j][1]:
                suffixes[j] = min(suffixes[j], lo)
    axes = [name for name, x, y in zip(("src","dst","sport","dport","proto"), prefixes, suffixes) if x >= y]
    if axes:
        if split_stats is not None:
            split_stats["or".join(axes)] += 1
            if len(local)==2:
                split_stats["exactly_two_candidates"] += 1
        return 1
    pending = [risk]
    for d in local:
        pending = [x for p in pending for x in minus(p,d)]
        if not pending:
            return 2
    return 3


def digest(items):
    return hashlib.sha256(b"".join(items)).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    source = json.loads(a.input.read_text(encoding="utf-8-sig"))
    summary = json.loads((a.out/"summary.json").read_text(encoding="utf-8"))
    check(summary["metadata"]["input_sha256"] == hashlib.sha256(a.input.read_bytes()).hexdigest(), "Changed input")
    with (a.out/"cases.csv").open(encoding="utf-8", newline="") as f:
        cases = list(csv.DictReader(f))
    with (a.out/"unique.csv").open(encoding="utf-8", newline="") as f:
        unique = list(csv.DictReader(f))
    idx = {(r["table"], r["policy"]): r for r in cases}
    check(len(idx) == len(cases), "Duplicate table-policy ID")
    summaries, all_digests, evidence = Counter(), {}, []
    for table in source:
        rules = table["rules"]
        cfg = digest(struct.pack(">IBIIIIHHHHB", r["prio"], {"ALLOW":2,"DENY":1}[r["action"]], *r["box"])
                     for r in rules)
        ordered = [(r["action"], box(r["box"])) for r in sorted(rules, key=lambda v:v["prio"])]
        for p in table["policies"]:
            name = (str(table["id"]), str(p["id"]))
            row = idx.pop(name)
            ph = digest(struct.pack(">IIIIHHHHB", *v) for v in p["boxes"])
            pair = digest([bytes.fromhex(cfg), bytes.fromhex(ph)])
            check((cfg, ph, pair) == tuple(row[j] for j in ["config_sha256", "policy_sha256","pair_sha256"]), name)
            all_digests.setdefault(pair, row)
            boxes = [box(v) for v in p["boxes"]]
            earlier, cnt, split_stats = [], Counter(), Counter()
            for action, r in ordered:
                if action == "DENY":
                    earlier.append(r)
                else:
                    for q in boxes:
                        hit = intersect(q, r)
                        if hit is not None:
                            if cnt[3]:
                                # Beyond a witness of violation, count all
                                # intersections but stop analyzing certificates.
                                cnt[4] += 1
                            else:
                                cnt[depth(hit, earlier, split_stats)] += 1
            n = sum(cnt.values())
            status = "no_risk" if n == 0 else ("violating" if cnt[3] else "safe_with_risk")
            check(row["status"] == status and int(row["risk"]) == n, name)
            check(int(row["n"]) == len(rules), name)
            check(int(row["Q"]) == len(boxes), name)
            check(int(row["risk_le_28"]) == (n <= 28) and int(row["risk_le_64"]) == (n <= 64), name)
            summaries[status] += 1
            if status == "safe_with_risk":
                summaries["eligible_risks"] += n
                summaries["one_deny_suffices"] += cnt[0]
                summaries.update({"split_"+k:v for k,v in split_stats.items()})
                summaries["requires_one_split"] += cnt[1]
                summaries["requires_more_than_one_level"] += cnt[2]
                for b in range(4):
                    s = row[f"b{b}_status"]
                    success = s == "CERTIFIED"
                    if b < 2 and s != "SEARCH_BUDGET_EXCEEDED":
                        check(success == (max(cnt) <= b), (name, b, cnt))
                    if success:
                        check(row[f"b{b}_verified"] == "1" and int(row[f"b{b}_examined_risks"]) == n, name)
                        check(cnt[1] + cnt[2] <= int(row[f"b{b}_multi_deny"]) <= n, name)
                        check(int(row[f"b{b}_tree_nodes_checked"]) == n*((1 << (b+1))-1), name)
                        summaries[f"b{b}_checks"] += 1
                    elif s == "PROVEN_NO_CERT_AT_DEPTH_B":
                        check(max(cnt) > min(1,b), name)
                evidence.append(dict(table=name[0], policy=name[1], pair_sha256=pair,
                                     risk=n, single_deny=cnt[0], one_split_required=cnt[1], deeper_required=cnt[2],
                                     dst_only=split_stats["dst"], two_candidates=split_stats["exactly_two_candidates"]))
            else:
                check(all(row[f"b{b}_status"] == "NOT_TESTED" for b in range(4)), name)
    check(not idx, "Unexpected output pairs")
    check(unique == list(all_digests.values()), "Deduplication error")
    for key, data in [("all_pairs", cases), ("unique_pairs", unique)]:
        target = summary[key]
        check(target["pairs"] == len(data), key)
        check(target["semantically_eligible_pairs"] == sum(r["status"] == "safe_with_risk" for r in data), key)
        for b in range(4):
            found = [r for r in data if r[f"b{b}_status"] == "CERTIFIED"]
            totals = target["depths"][str(b)]
            check(totals["certified_pairs"] == len(found), key)
            check(totals["multi_deny_certs_in_successes"] == sum(int(r[f"b{b}_multi_deny"]) for r in found), key)
    details = dict(checked_pairs=len(cases), unique_pairs=len(all_digests), **summaries)
    with (a.out/"direct_geometry.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["table","policy","pair_sha256","risk","single_deny","one_split_required","deeper_required","dst_only","two_candidates"])
        writer.writeheader()
        writer.writerows(evidence)
    (a.out/"checks.json").write_text(json.dumps(details, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(details))


if __name__ == "__main__":
    main()
