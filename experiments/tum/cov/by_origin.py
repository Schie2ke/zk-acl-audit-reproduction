"""Aggregate coverage by policy origin. Every row counts table-policy pairs."""
import argparse, collections, csv
from pathlib import Path


def nset(rows, key):
    return len({r[key] for r in rows})


def summary(key, grouping, data):
    live = [r for r in data if r["status"] == "safe_with_risk"]
    nontrivial = [r for r in live if r["b0_status"] == "PROVEN_NO_CERT_AT_DEPTH_B"]
    ans = dict(group=key, counting=grouping, pairs=len(data), distinct_configs=nset(data, "config_sha256"),
               distinct_policies=nset(data,"policy_sha256"), empty_table_pairs=sum(int(r["n"])==0 for r in data),
               violating=sum(r["status"]=="violating" for r in data),
               no_risk=sum(r["status"]=="no_risk" for r in data), safe_with_risk=len(live),
               eligible_configs=nset(live,"config_sha256"), eligible_policies=nset(live,"policy_sha256"),
               eligible_risks=sum(int(r["risk"]) for r in live),
               eligible_min_rules=min([int(r["n"]) for r in live], default=""),
               eligible_max_rules=max([int(r["n"]) for r in live], default=""),
               eligible_max_risks=max([int(r["risk"]) for r in live], default=""),
               over_28=sum(int(r["risk"]) > 28 for r in live), over_64=sum(int(r["risk"]) > 64 for r in live),
               nontrivial=len(nontrivial), nontrivial_configs=nset(nontrivial,"config_sha256"),
               nontrivial_tables=nset(nontrivial,"table"), nontrivial_policies=nset(nontrivial,"policy_sha256"))
    for b in (0,1,2,3):
        prefix=f"b{b}_"
        ok = [r for r in live if r[prefix+"verified"] == "1"]
        ans[prefix+"success"] = len(ok)
        ans[prefix+"first_success"] = sum(r["min_success_b"]==str(b) for r in ok)
        ans[prefix+"success_at_K28"] = sum(int(r["risk"])<=28 for r in ok)
        ans[prefix+"multi_deny_certs"] = sum(int(r[prefix+"multi_deny"]) for r in ok)
        ans[prefix+"total_certs"] = sum(int(r["risk"]) for r in ok)
        ans[prefix+"pair_rate"] = format(len(ok)/len(live),".8f") if live else ""
        ans[prefix+"budget_hit"] = sum(r[prefix+"status"]=="SEARCH_BUDGET_EXCEEDED" for r in live)
    if ans["safe_with_risk"]+ans["violating"]+ans["no_risk"] != ans["pairs"]:
        raise ValueError("Unclassified pair")
    return ans


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    with (a.out/"cases.csv").open(encoding="utf-8", newline="") as f:
        rows=list(csv.DictReader(f))
    groups = {name:[r for r in rows if r["family"]==name] for name in ["fixed","deny","hull","intersection","intersection_hull"]}
    if sum(len(g) for g in groups.values()) != len(rows):
        raise ValueError("Unknown family")
    groups["diagnostic"]=[r for r in rows if r["family"]!="fixed"]
    groups["diagnostic_N128plus"]=[r for r in groups["diagnostic"] if int(r["n"])>=128]
    groups["diagnostic_N512plus"]=[r for r in groups["diagnostic"] if int(r["n"])>=512]
    groups["fixed_nonempty"]=[r for r in groups["fixed"] if int(r["n"])>0]
    groups["fixed_S10"]=[r for r in groups["fixed"] if r["table"].startswith("S10_")]
    groups["diagnostic_S10"]=[r for r in groups["diagnostic"] if r["table"].startswith("S10_")]
    for port in sorted({r["policy"] for r in groups["fixed"]}):
        groups["fixed_"+port]=[r for r in groups["fixed"] if r["policy"]==port]
    for stem in ("S10_filter_109","S10_filter_1010"):
        groups["diagnostic_"+stem]=[r for r in groups["diagnostic"] if r["table"]==stem]
    lines = []
    for key, group in groups.items():
        for kind in ("raw","unique"):
            sub = group if kind=="raw" else list({r["pair_sha256"]:r for r in reversed(group)}.values())
            lines.append(summary(key,kind,sub))
    with (a.out/"by_origin.csv").open("w", encoding="utf-8", newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(lines[0]))
        w.writeheader()
        w.writerows(lines)
    print("group count pairs violating no_risk eligible b0 b1 b2 b3 multi_b2 certs_b2 >K28")
    for r in lines:
        if r["group"] in list(groups)[:9] or r["group"].startswith("diagnostic_S10"):
            print(*(r[k] for k in ("group","counting","pairs","violating","no_risk","safe_with_risk",
                                   "b0_success","b1_success","b2_success","b3_success","b2_multi_deny_certs","b2_total_certs","over_28")))


if __name__ == "__main__":
    main()
