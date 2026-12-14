"""Generate the TUM input projections for S7. No stored proof or witness is an input."""

import os
import sys
from pathlib import Path

sys.path.insert(0, os.environ["ROOT"])
import copy
import hashlib
import json

from exact_oracle import exact_safe_box_subtract
from models import Box5D, Policy, Rule

src = Path(sys.argv[1])
tables = {t["id"]: t for t in json.loads((src / "tables.json").read_bytes())}
bench = (src / "bench_cases.json").read_bytes()
assert (
    hashlib.sha256(bench).hexdigest()
    == "a1dd3c31103cf52d6f7600fe863a31edb004388ee52ec6a0dd4087fb5ae03afa"
)
test = next(t for t in json.loads(bench) if t["id"] == "S10_filter_1010_deny-0009")


def verdict(acl, boxes):
    return exact_safe_box_subtract(
        [Rule(r["prio"], r["action"], Box5D(*r["box"])) for r in acl],
        Policy("S7", tuple(Box5D(*b) for b in boxes)),
    )[0]


result = {}
for n, chain, count in [
    (16, "S10_filter_1111", 10),
    (64, "S10_filter_0", 58),
    (256, "S10_filter_1010", 244),
]:
    tableset = tables[chain]
    base = tableset["rules"]
    assert len(base) == count
    boxes = [
        [3221225984, 3221226239, 3325256704, 3325256959, 0, 65535, port, port, 1]
        for port in [3389, 445, 22, 23][: 4 if n == 16 else 2]
    ]
    if n == 256:
        assert base == test["rules"]
        boxes = test["boxes"] + [
            [3221225984, 3221226239, 2208239593, 2208239593, 0, 65535, 11, 11, 3]
        ]
    first = copy.deepcopy(base)
    i = 39 if n == 256 else 0
    assert first[i]["action"] == "ALLOW" and first[i]["box"][4] == 0
    first[i]["box"][4] = 1024
    states = [base, first]
    if n == 64:
        second = copy.deepcopy(first)
        second.extend(
            [
                {"action": "DENY", "prio": 100, "box": boxes[0]},
                {"action": "ALLOW", "prio": 101, "box": boxes[0]},
            ]
        )
        states.append(second)
        assert not verdict(second[:-2] + [second[-1]], boxes)
    if n == 256:
        second = copy.deepcopy(first)
        second[i]["box"][4] = 512
        states.append(second)
        assert not verdict(second[1:], boxes)
    assert all(verdict(r, boxes) for r in states)
    assert not verdict([{"action": "ALLOW", "prio": 0, "box": boxes[0]}] + base, boxes)
    result[n] = {
        "id": chain,
        "N": n,
        "Q": len(boxes),
        "boxes": boxes,
        "states": states,
        "active": count,
        "oracle_verdict": True,
    }
    print(n, chain, len(base), len(states), "safe; negative control rejected")
Path("fixtures.json").write_text(
    json.dumps(result, separators=(",", ":")), encoding="utf8"
)
