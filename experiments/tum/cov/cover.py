"""Recheck the manuscript's static certificate search on normalized ACLs.

Usage: python -B cover.py --repo <zk-acl-audit-github> --input acl.jsonl --out results
Each JSON line stores id, ordered rules with prio/action/box, and policies
with id/boxes. A box stores inclusive sIP, dIP, sPort, dPort endpoints
followed by protocol mask TCP=1, UDP=2, both=3. No implicit ACCEPT.
No network, no fresh Groth16 setup. These are certificate feasibility
checks in the reference verifier, distinct from circuit proofs.
"""
from __future__ import annotations
from pathlib import Path
import argparse
import csv
from collections import Counter
import hashlib
import json
import platform
import sys

sys.dont_write_bytecode = True
BUDGET = 1500
STRATEGY = "lock_reuse_first"
DEPTHS = (0, 1, 2, 3)
CAPS = (28, 64)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_input(path):
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        with path.open(encoding="utf-8-sig") as f:
            for ln in f:
                if ln.strip():
                    yield json.loads(ln)
    else:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict):
            if "tables" in data:
                yield from data["tables"]
            else:
                yield data
        else:
            yield from data


def check(condition, message):
    if not condition:
        raise ValueError(message)


def parse_box(v):
    keys = "src_l src_u dst_l dst_u sp_l sp_u dp_l dp_u proto_mask".split()
    if isinstance(v, dict):
        v = [v[k] for k in keys]
    check(len(v) == 9 and all(type(x) == int for x in v), "Box must contain 9 integers")
    for i in (0, 2, 4, 6):
        check(0 <= v[i] <= v[i + 1] <= (0xffffffff if i < 4 else 0xffff), "Invalid endpoints")
    check(v[-1] in (1, 2, 3), "Invalid protocol mask")
    return Box5D(*v)


def parse_rule(v):
    action = v["action"]
    check(action in ("DENY", "ALLOW"), "Use only real rules. Omit terminal dummy padding.")
    priority = v["prio"]
    check(type(priority) == int and 0 <= priority <= 0xffffffff, "Invalid priority")
    return Rule(priority, action, parse_box(v["box"]))


def config_fingerprint(rules):
    return hashlib.sha256(b"".join(r.serialize() for r in rules)).hexdigest()


def for_table(table, policies):
    ident = table["id"]
    rules = [parse_rule(v) for v in table["rules"]]
    n_active = len(rules)
    capacity = 1 << (max(1, n_active) - 1).bit_length()
    fingerprint = config_fingerprint(rules)
    padded = rules + [DUMMY_RULE] * (capacity - len(rules))
    cp = ControlPlane(b"TUM-coverage-offline-test", rng_seed=404)
    cfg = snap = None
    selected = table.get("policies") if policies is None else policies
    check(selected, f"No policies in table {ident}")
    for pol in selected:
        p_id = str(pol["id"])
        policy = Policy(p_id, tuple(parse_box(b) for b in pol["boxes"]))
        check(policy.forbidden_boxes, "Empty prohibition")
        check(len(set(policy.forbidden_boxes)) == len(policy.forbidden_boxes), "Repeated policy box")
        # Risk instances refer to ALLOW slot + prohibition index, not to
        # packets. Duplicate ALLOWs are retained. Do not count DENY overlaps.
        risks = [(i, q) for i, r in enumerate(rules) if r.action == "ALLOW"
                 for q, fq in enumerate(policy.forbidden_boxes) if not r.box.intersect(fq).is_empty()]
        safe, witness = exact_safe_box_subtract(rules, policy)
        check(safe == (witness is None), "Inconsistent oracle status")
        check(risks or safe, "A violation must touch an ALLOW")
        semantic = "violating" if not safe else ("no_risk" if not risks else "safe_with_risk")
        # Id-free, order-sensitive digests. Preserve box order as q
        # identifies a risk and processing order can affect lock reuse.
        p_sha = hashlib.sha256(b"".join(b.serialize() for b in policy.forbidden_boxes)).hexdigest()
        pair_sha = hashlib.sha256(bytes.fromhex(fingerprint + p_sha)).hexdigest()
        row = dict(table=ident, policy=p_id, family=pol.get("family",""), config_sha256=fingerprint,
                   policy_sha256=p_sha, pair_sha256=pair_sha, n=n_active,
                   n_allow=sum(r.action == "ALLOW" for r in rules), padded_N=capacity,
                   Q=len(policy.forbidden_boxes), risk=len(risks), status=semantic,
                   risk_le_28=int(len(risks) <= 28), risk_le_64=int(len(risks) <= 64))
        # Reference-only depth sweep. K is deliberately nonbinding so that
        # count overflows remain distinguishable from geometric failures.
        k_search = max(CAPS[-1], len(risks))
        row["K_search"] = k_search
        row["min_success_b"] = ""
        for b in DEPTHS:
            prefix = f"b{b}_"
            details = dict(status="NOT_TESTED", verified="", multi_deny="", max_effective_depth="",
                           locks="", nodes="", examined_risks="", cited_leaves="", tree_nodes_checked="")
            if semantic == "safe_with_risk":
                if cfg is None:
                    cfg, snap = cp.commit_snapshot(str(ident), 1, 1000, padded)
                tier = CircuitTier(f"search_b{b}", b=b, K_cov=k_search, k_max=4)
                result, proof, _, _, stats = AuditProver(rng_seed=404+b).prove_full(
                    padded, cfg, snap, policy, tier, strategy=STRATEGY, node_budget=BUDGET)
                check(result in ("CERTIFIED", "PROVEN_NO_CERT_AT_DEPTH_B", "SEARCH_BUDGET_EXCEEDED"),
                      f"Unexpected search status {result}")
                details.update(status=result, nodes=stats["solver_nodes"], examined_risks=stats["risky_instances"])
                if result == "CERTIFIED":
                    check(proof is not None and set(proof.risk_certs) == set(risks),
                          "Certificate keys do not match risk indices")
                    ok, reason, cost = AuditVerifier(cp, str(ident), capacity).verify_full(proof, policy)
                    check(ok, f"Reference verifier rejected {ident}/{p_id}/b{b}: {reason}")
                    if row["min_success_b"] == "":
                        row["min_success_b"] = b
                    details.update(verified=1, multi_deny=stats["multi_deny_certs"],
                                   max_effective_depth=stats["max_eff_depth"],
                                   locks=stats["new_locks_set"], tree_nodes_checked=cost["tree_nodes_checked"],
                                   cited_leaves=sum(c.non_empty_leaf_count() for c, _, _ in proof.risk_certs.values()))
                else:
                    check(proof is None, "Unsuccessful result returned a proof")
                    check(result != "PROVEN_NO_CERT_AT_DEPTH_B" or row["min_success_b"] == "",
                          "A deeper search cannot disprove a verified lower-depth certificate")
            row.update({prefix + k: v for k, v in details.items()})
        yield row


def summarize(rows):
    eligible = [r for r in rows if r["status"] == "safe_with_risk"]
    out = dict(pairs=len(rows), tables=len({r["table"] for r in rows}),
               normalized_rule_lists=len({r["config_sha256"] for r in rows}),
               semantically_eligible_pairs=len(eligible),
               eligible_tables=len({r["table"] for r in eligible}),
               violating=sum(r["status"] == "violating" for r in rows),
               safe_no_risk=sum(r["status"] == "no_risk" for r in rows),
               eligible_risks=sum(r["risk"] for r in eligible),
               eligible_over_28=sum(r["risk"] > 28 for r in eligible),
               eligible_over_64=sum(r["risk"] > 64 for r in eligible),
               min_success_b=dict(Counter(str(r["min_success_b"]) if r["min_success_b"] != "" else "none" for r in eligible)),
               depths={})
    for b in DEPTHS:
        key = f"b{b}_"
        good = [r for r in eligible if r[key + "verified"] == 1]
        out["depths"][b] = dict(statuses=dict(Counter(r[key+"status"] for r in eligible)),
                  certified_pairs=len(good),
                  pair_coverage=(len(good)/len(eligible) if eligible else None),
                  certified_within_28=sum(r["risk"] <= 28 for r in good),
                  certified_within_64=sum(r["risk"] <= 64 for r in good),
                  certified_and_N2048_Q2_K28=sum(r["risk"] <= 28 and r["Q"] <= 2 and r["n"] <= 2048 for r in good),
                  risk_certs_in_successes=sum(r["risk"] for r in good),
                  multi_deny_certs_in_successes=sum(r[key + "multi_deny"] for r in good),
                  pairs_with_multi_deny=sum(r[key + "multi_deny"] > 0 for r in good))
    return out


def unique(rows):
    seen = {}
    for r in rows:
        k = r["pair_sha256"]
        if k in seen:
            old = seen[k]
            check(all(r[j] == old[j] for j in r if j not in ("table", "policy", "family")),
                  f"Results differ for identical inputs {k}")
        else:
            seen[k] = r
    return list(seen.values())


def group(rows, key):
    groups = {}
    for r in rows:
        groups.setdefault(r[key], []).append(r)
    return {g: dict(raw=summarize(subset), dedup=summarize(unique(subset)))
            for g, subset in sorted(groups.items())}


def main():
    global Box5D, Policy, Rule, DUMMY_RULE, CircuitTier, ControlPlane, AuditVerifier, AuditProver, exact_safe_box_subtract
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", required=True, type=Path)
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--policies", type=Path, help="Optional JSON array of external prohibitions applied to every rule list")
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    sys.path.insert(0, str(a.repo.resolve()))
    from models import Box5D, Policy, Rule, DUMMY_RULE, CircuitTier
    from state_machine import ControlPlane, AuditVerifier, AuditProver
    from exact_oracle import exact_safe_box_subtract
    modules = ["state_machine.py", "models.py", "certificate.py", "exact_oracle.py"]
    a.out.mkdir(parents=True, exist_ok=True)
    policies = json.loads(a.policies.read_text(encoding="utf-8-sig")) if a.policies else None
    metadata = dict(reference_sha256={m: sha(a.repo / m) for m in modules}, input_sha256=sha(a.input),
                    policies_sha256=sha(a.policies) if a.policies else None, python=platform.python_version(),
                    solver=STRATEGY, node_budget=BUDGET, script_sha256=sha(__file__))
    summary_path = a.out / "summary.json"
    rows = []
    seen = set()
    writer = None
    with (a.out / "cases.csv").open("w", encoding="utf-8", newline="") as f:
        for table in read_input(a.input):
            for r in for_table(table, policies):
                uid = (r["table"], r["policy"])
                check(uid not in seen, f"Duplicate pair {uid}")
                seen.add(uid)
                rows.append(r)
                if writer is None:
                    writer = csv.DictWriter(f, fieldnames=list(r))
                    writer.writeheader()
                writer.writerow(r)
            f.flush()
    check(rows, "Empty experiment")
    dedup = unique(rows)
    with (a.out / "unique.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(dedup[0]))
        writer.writeheader()
        writer.writerows(dedup)
    out = dict(metadata=metadata, all_pairs=summarize(rows), unique_pairs=summarize(dedup),
               by_family=group(rows, "family"))
    if len({r["policy"] for r in rows}) <= 50:
        out["by_policy"] = group(rows, "policy")
    summary_path.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out["all_pairs"], ensure_ascii=False))


if __name__ == "__main__":
    main()
