"""Parse IPv4 exit rules and check the strict single-edit cohort predicate."""
from functools import lru_cache
from ipaddress import IPv4Network

MAX_IP = 2**32 - 1


@lru_cache(None)
def parse(line):
    action, match = line.split()
    addr, ports = match.split(":")
    net = IPv4Network(addr if addr != "*" else "0.0.0.0/0", strict=False)
    bounds = ports.replace("*", "1-65535").split("-")
    return (action == "reject", int(net.network_address), int(net.broadcast_address),
            int(bounds[0]), int(bounds[-1]))


def eligible(before, after):
    a, b = before[0], after[0]
    if len(a) != len(b) or len(a) > 32 or before[2] == after[2]:
        return
    changed = [i for i, rule in enumerate(a) if rule != b[i]]
    if len(changed) != 1:
        return
    h, = changed
    for row in (before, after):
        ip = int(IPv4Network(row[2]).network_address)
        if row[0][h] != (True, ip, ip, 1, 65535):
            return
    old = a[h][1]
    allows = [i for i, (deny, x, y, lo, hi) in enumerate(a) if not deny and lo <= 25 <= hi]
    if len(allows) != 1 or not a[allows[0]][1] <= old <= a[allows[0]][2]:
        return
    if any(d and x <= old <= y and lo <= 25 <= hi for d, x, y, lo, hi in a[:h]):
        return
    # A shared all-address deny precedes the sole relevant allow in both versions.
    for j in range(h + 1, allows[0]):
        d, x, y, lo, hi = a[j]
        if d and (x, y) == (0, MAX_IP) and lo <= 25 <= hi:
            return h + 1, j + 1, allows[0] + 1
