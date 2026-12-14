"""Rebuild the fixed-occupancy seed without loading any historic update stream."""
import json
import random
import sys
from dataclasses import astuple
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from typing import List, Sequence, Tuple
from models import Box5D, IPV4_MAX, PORT_MAX, PROTO_BOTH, PROTO_TCP, PROTO_UDP, Policy, Rule, cidr_to_range
from run_checkpoint2 import pad_rules


def make_16subnet_policy() -> Tuple[Policy, List[Tuple[int, int]]]:
    """Forbidden region: two external /16 blocks to 16 internal /24 subnets
    10.20.0.0/24 .. 10.20.15.0/24 (merged as 10.20.0.0/20) on sensitive ports [3300, 3399].
    Using Q=2 external source intervals keeps full-scan crisp while dst spans 16 distinct /24 zones.
    """
    dst_all_l, dst_all_u = cidr_to_range("10.20.0.0/20")  # 16 contiguous /24 subnets!
    subnets = [cidr_to_range(f"10.20.{s}.0/24") for s in range(16)]
    # Two disjoint non-RFC1918 source blocks
    src_blocks = [
        cidr_to_range("198.51.0.0/16"),
        cidr_to_range("203.0.0.0/16"),
    ]
    boxes = tuple(
        Box5D(sl, su, dst_all_l, dst_all_u, 0, PORT_MAX, 3300, 3399, PROTO_BOTH)
        for (sl, su) in src_blocks
    )
    return (Policy("multi_subnet_16zones", boxes), subnets)


def build_granular_baseline(
    rng: random.Random,
    policy: Policy,
    subnets: Sequence[Tuple[int, int]],
    n_tier: int = 256,
) -> List[Rule]:
    """Build a 16-subnet firewall with NO catch-all DENY across all subnets:
    - Each of the 16 subnets has its own granular DENY protections (mix of 2-way TCP/UDP splits,
      2-way port splits, and redundant per-subnet overlapping DENYs).
    - Half the subnets initially have active shadowed ALLOWs (so ~16-24 DENYs start locked),
      while the other subnets have unlocked DENYs waiting to be locked as services roll out.
    """
    rules: List[Rule] = []
    prio = 100
    src_blocks = [(b.src_l, b.src_u) for b in policy.forbidden_boxes]

    for s_idx, (dl, du) in enumerate(subnets):
        for sb_idx, (sl, su) in enumerate(src_blocks):
            base_box = Box5D(sl, su, dl, du, 0, PORT_MAX, 3300, 3399, PROTO_BOTH)
            mode = (s_idx + sb_idx) % 3
            if mode == 0:
                # 2-way TCP/UDP split DENYs (requires b>=1, 2 locks!)
                rules.append(Rule(prio, "DENY", base_box.with_proto(PROTO_TCP)))
                prio += 5
                rules.append(Rule(prio, "DENY", base_box.with_proto(PROTO_UDP)))
                prio += 5
            elif mode == 1:
                # 2-way port split DENYs (requires b>=1, 2 locks!)
                rules.append(Rule(prio, "DENY", base_box.with_axis(3, 3300, 3349)))
                prio += 5
                rules.append(Rule(prio, "DENY", base_box.with_axis(3, 3350, 3399)))
                prio += 5
            else:
                # Redundant overlapping single DENYs
                rules.append(Rule(prio, "DENY", base_box))
                prio += 5
                rules.append(Rule(prio, "DENY", base_box.with_axis(3, 3290, 3410)))
                prio += 5

    # Active shadowed ALLOWs on subnets 0..7 initially (targeting specific subnets)
    aprio = 2000
    for s_idx in range(8):
        dl, du = subnets[s_idx]
        for (sl, su) in src_blocks:
            rules.append(Rule(aprio, "ALLOW", Box5D(sl, su, dl, du, 0, PORT_MAX, 3250, 3450, PROTO_BOTH)))
            aprio += 10

    # Ordinary non-risky ALLOWs on port 443 across subnets
    for s_idx in range(16):
        dl, du = subnets[s_idx]
        rules.append(Rule(aprio, "ALLOW", Box5D(0, IPV4_MAX, dl, du, 0, PORT_MAX, 443, 443, PROTO_TCP)))
        aprio += 10

    return pad_rules(rules, n_tier)


def build():
    policy, subnets = make_16subnet_policy()
    rules = build_granular_baseline(random.Random(0), policy, subnets)
    return {
        "policy_name": policy.name,
        "forbidden_boxes": [list(astuple(box)) for box in policy.forbidden_boxes],
        "init_rules": [dict(prio=r.prio, action=r.action, box=list(astuple(r.box))) for r in rules],
    }


if __name__ == "__main__":
    with Path("initial.json").open("x", encoding="utf-8") as out:
        json.dump(build(), out, separators=(",", ":"))
