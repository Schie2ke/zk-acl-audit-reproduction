#!/usr/bin/env python3
"""Independent bounded decision check for TUM filter_N chain projections.

Stateless query domain: at subchain entry, tracked NEW IPv4 packets, TCP
SYN or UDP. No caller/interface predicates. No claims about whole firewalls.
The raw interpreter keeps each multiport list intact. The projected ACL uses
a separate priority-bitset evaluator. Neither derives decisions from the other.
All addresses and packet contents stay in memory. Only aggregate counts are
written. This is a sampled regression test, not an equivalence proof.
"""
import argparse
import bisect
import collections
import csv
import hashlib
import ipaddress
import json
import random
import re
import shlex
import sys
from pathlib import Path

LIMITS = (2**32 - 1, 2**32 - 1, 65535, 65535)
CHAIR = "configs_chair_for_Network_Architectures_and_Services"
PROTOS = {"tcp": 1, "udp": 2}
COUNTS = ("raw_lines", "raw_after_default", "raw_continuations",
          "raw_reversed_ranges", "raw_other_protocol", "raw_multiport", "projected_rules",
          "raw_probes", "projected_extra_probes", "random_extra_probes",
          "tcp_probes", "udp_probes", "raw_allow", "raw_explicit_deny",
          "raw_default_deny", "projected_allow", "probes", "mismatches")

def check(condition, reason):
    if not condition:
        raise ValueError(reason)

def read_source(path):
    # Only iptables-save, not human-formatted iptables -L or ip6tables-save.
    body = path.read_text(encoding="utf-8").splitlines()
    check(body.count("*filter") == 1, "missing or repeated filter table")
    start = body.index("*filter") + 1
    end = body.index("COMMIT", start)
    eligible, chains = set(), collections.defaultdict(list)
    for line in body[start:end]:
        if line.startswith("-A FORWARD "):
            target = re.search(r" -j (filter_[0-9]+)$", line)
            if target:
                eligible.add(target[1])
        elif re.match(r"^-A filter_([0-9]+|DEFAULT) ", line):
            tokens = shlex.split(line)
            chains[tokens[1]].append(tokens[2:])
    # ICMP alone is accepted. Both rate limiter outcomes deny TCP/UDP.
    check(chains["filter_DEFAULT"] == [
        ["-p","icmp","-j","ACCEPT"],
        ["-m","limit","--limit","100/min","-j","REJECT",
            "--reject-with","icmp-port-unreachable"],
        ["-j","DROP"]], "unsupported filter_DEFAULT behavior")
    check(all(chains[x] for x in eligible), "empty or missing direct subchain")
    return {key: chains[key] for key in sorted(eligible)}

def parse_raw(tokens):
    # Fail closed if the input grammar changes. NEW is true by construction.
    # A SYN packet has only SYN set in FIN,SYN,RST,ACK.
    options, modules = {}, []
    it = iter(tokens)
    for key in it:
        if key == "-m":
            modules.append(next(it))
            continue
        check(key in {"-p","-s","-d","--state","--tcp-flags","--dport",
                      "--dports","--set","--name","--rsource","-j",
                      "--reject-with"} and key not in options,
              "unsupported or duplicated argument")
        if key in {"--set","--rsource"}:
            options[key] = True
        elif key == "--tcp-flags":
            options[key] = next(it), next(it)
        else:
            options[key] = next(it)
    check(set(modules) <= {"tcp","udp","multiport","state","recent","sctp"},
          "unsupported match module")
    check(options.get("--state", "NEW") == "NEW", "other state expression")
    if "--tcp-flags" in options:
        check(options["--tcp-flags"] == ("FIN,SYN,RST,ACK","SYN")
              and options.get("-p") == "tcp", "unexpected flags")
    proto = options.get("-p", "any")
    check(proto in {"tcp","udp","sctp","gre","esp","any"}, "unsupported protocol")
    target = options.get("-j")
    if target is None:
        check("recent" in modules and options.get("--set") and options.get("--rsource"),
              "unsupported nonterminating match")
        return "continuation"
    check("recent" not in modules and not ({"--set","--name","--rsource"} & options.keys()),
          "unsupported recent condition")
    check(target in {"ACCEPT","REJECT","DROP","filter_DEFAULT"}, "unsupported target")
    if target == "filter_DEFAULT":
        check(tokens == ["-j", "filter_DEFAULT"], "conditional default jump")
        return "default"
    if proto not in {"tcp","udp","any"}:
        return "other"
    masks, networks = [], []
    for field in ("-s","-d"):
        ip = ipaddress.IPv4Network(options.get(field,"0.0.0.0/0"), strict=True)
        masks.append(int(ip.netmask))
        networks.append(int(ip.network_address))
    check(not {"--dport","--dports"} <= options.keys(), "conflicting port arguments")
    ranges = []
    for raw in options.get("--dports",options.get("--dport","0:65535")).split(","):
        lo, _, hi = raw.partition(":")
        low, high = int(lo or "0"), int(hi or ("65535" if ":" in raw else lo))
        check(0 <= low <= 65535 and 0 <= high <= 65535, "invalid port range")
        ranges.append((low,high))
    return (masks[0], networks[0], masks[1], networks[1], tuple(ranges),
            PROTOS.get(proto,3), "allow" if target == "ACCEPT" else "explicit_deny")

def raw_rules(chain, count):
    rules = []
    count["raw_lines"] = len(chain)
    for i, tokens in enumerate(chain):
        rule = parse_raw(tokens)
        if rule == "default":
            count["raw_after_default"] = len(chain)-i-1
            return rules
        if rule == "continuation":
            count["raw_continuations"] += 1
        elif rule == "other":
            count["raw_other_protocol"] += 1
        else:
            count["raw_multiport"] += int("--dports" in tokens)
            count["raw_reversed_ranges"] += sum(low>high for low,high in rule[4])
            rules.append(rule)
    raise ValueError("no unconditional filter_DEFAULT jump")

def raw_decision(packet, raw):
    src, dst, _, dport, proto = packet
    for sm, sn, dm, dn, ports, protocols, result in raw:
        if (src & sm) == sn and (dst & dm) == dn and protocols & proto:
            for lower, upper in ports:
                if lower <= dport <= upper:
                    return result
    return "default_deny"

def bit_index(rows):
    # Map each interval endpoint to an event, track active rows at each key.
    # Bit i represents the row with priority i+1. Lowest set bit wins.
    events = [collections.defaultdict(int) for _ in range(4)]
    by_protocol = {1:0,2:0}
    allowed = 0
    for i,row in enumerate(rows):
        box = row["box"]
        bit = 1 << i
        check(row["prio"] == i+1, "nonsequential priority")
        check(row["action"] in {"ALLOW","DENY"}, "unexpected decision label")
        check(len(box)==9 and box[-1] in {1,2,3} and all(type(x) is int for x in box),
              "invalid projected box")
        if row["action"] == "ALLOW":
            allowed |= bit
        for k, limit in enumerate(LIMITS):
            lower, upper = box[2*k:2*k+2]
            check(0 <= lower <= upper <= limit, "out-of-domain projected range")
            events[k][lower] ^= bit
            events[k][upper+1] ^= bit
        for proto in by_protocol:
            if box[-1] & proto:
                by_protocol[proto] |= bit
    index = []
    for changes in events:
        changes[0] ^= 0
        keys = sorted(changes)
        active, masks = 0, []
        for k in keys:
            active ^= changes[k]
            masks.append(active)
        index.append((keys,masks))
    def decide(packet):
        active = by_protocol[packet[-1]]
        for value, (keys,masks) in zip(packet,index):
            active &= masks[bisect.bisect_right(keys,value)-1]
            if not active:
                return False
        return bool((active & -active) & allowed)
    return decide

def raw_intervals(raw):
    for sm, sn, dm, dn, ports, protocols, _ in raw:
        for low, high in ports:
            # A reversed range is unsatisfiable in raw_decision. For probing
            # only, sample both endpoints, adjacent values and the midpoint.
            low, high = min(low,high), max(low,high)
            yield (sn, sn | (~sm & LIMITS[0]), dn, dn | (~dm & LIMITS[1]),
                   0, 65535, low, high, protocols)

def boundary(box, packets):
    # For each protocol in the box: two diagonal corners plus the midpoint.
    # Perturb each axis independently to both inclusive endpoints and both
    # adjacent out-of-range values (when representable). Probe the opposite
    # protocol at the midpoint too. The set deduplicates within each chain.
    lows, highs = tuple(box[:8:2]), tuple(box[1:8:2])
    mid = tuple((l+h)//2 for l,h in zip(lows,highs))
    for proto in (1,2):
        packets.add(mid+(proto,))
        if not (box[8] & proto):
            continue
        packets.add(lows+(proto,))
        packets.add(highs+(proto,))
        for i, (lo, hi, limit) in enumerate(zip(lows,highs,LIMITS)):
            for v in (lo-1, lo, hi, hi+1):
                if 0 <= v <= limit:
                    packets.add(mid[:i]+(v,)+mid[i+1:]+(proto,))

def run_table(table, chain, n_random):
    count = collections.Counter()
    raw = raw_rules(chain, count)
    rows = sorted(table["rules"], key=lambda r:r["prio"])
    count["projected_rules"] = len(rows)
    projected = bit_index(rows)
    packets = set()
    for box in raw_intervals(raw):
        boundary(box, packets)
    count["raw_probes"] = len(packets)
    for row in rows:
        boundary(row["box"], packets)
    count["projected_extra_probes"] = len(packets)-count["raw_probes"]
    before = len(packets)
    seed = hashlib.sha256(("TUM-entry-boundary-v1|"+table["id"]).encode()).digest()
    rng = random.Random(int.from_bytes(seed,"big"))
    for proto in (1,2):
        for _ in range(n_random):
            packets.add((rng.getrandbits(32),rng.getrandbits(32),
                         rng.getrandbits(16),rng.getrandbits(16),proto))
    count["random_extra_probes"] = len(packets)-before
    for packet in packets:
        raw_label = raw_decision(packet,raw)
        model = projected(packet)
        count["raw_"+raw_label] += 1
        count["projected_allow"] += model
        count["tcp_probes" if packet[-1]==1 else "udp_probes"] += 1
        count["mismatches"] += int((raw_label=="allow") != model)
    count["probes"] = len(packets)
    return count

def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--corpus",required=True,type=Path,
                     help="net-network root or TUM chair subdirectory")
    cli.add_argument("--tables",required=True,type=Path)
    cli.add_argument("--out",required=True,type=Path,help="directory for summary.json and by_table.csv")
    cli.add_argument("--random",type=int,default=64,help="extra uniform packets per chain per protocol")
    args = cli.parse_args()
    check(args.random > 0, "expected positive sample size")
    corpus = args.corpus / CHAIR if (args.corpus / CHAIR).is_dir() else args.corpus
    files = sorted(list(corpus.glob("iptables-save-*"))+list(corpus.glob("iptables_[0-9]*")))
    check(len(files)==10, "expected ten chair IPv4 snapshots")
    raw, digests = {}, {}
    for path in files:
        digests[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
        for name, chain in read_source(path).items():
            raw[(path.name,name)] = chain
    data = args.tables.read_bytes()
    tables = json.loads(data.decode("utf-8-sig"))
    keys = [(Path(t["source"].replace(chr(92),"/")).name,t["chain"]) for t in tables]
    check(len(tables)==len(raw) and set(keys)==set(raw), "snapshot-chain coverage mismatch")
    check(len({t["id"] for t in tables})==len(tables), "duplicate table identifier")
    results, totals = [], collections.Counter()
    for table, key in zip(tables, keys):
        counts = run_table(table,raw[key],args.random)
        totals.update(counts)
        results.append({"id":table["id"],**{field:counts[field] for field in COUNTS}})
    summary = {"scope":"direct FORWARD-called filter_N chain entry, NEW TCP SYN or UDP",
               "evidence":"sampled first-match decisions, no full-firewall claim",
               "snapshots":len(files),"chains":len(raw),
               "random_per_chain_per_protocol":args.random,
               "chains_with_mismatches":sum(x["mismatches"]>0 for x in results),
               **{field:totals[field] for field in COUNTS},
               "tables_sha256":hashlib.sha256(data).hexdigest(),
               "source_sha256":digests}
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out/"summary.json").write_text(json.dumps(summary,indent=2)+"\n",encoding="utf-8")
    with (args.out/"by_table.csv").open("w",encoding="utf-8",newline="") as f:
        writer = csv.DictWriter(f,["id",*COUNTS])
        writer.writeheader()
        writer.writerows(results)
    print(json.dumps({k:v for k,v in summary.items() if k!="source_sha256"}))
    return int(totals["mismatches"]>0)

if __name__=="__main__":
    sys.exit(main())
