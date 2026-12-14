"""Select the normalized June 2016 cases from public-source output or a local archive."""
from pathlib import Path
import hashlib
import json
import sys
import zipfile

if not __debug__ or len(sys.argv) != 2:
    raise SystemExit("Run python -B prepare.py bench_cases.json (or TUM_ACL_Evidence.zip)")
source = Path(sys.argv[1])
if source.suffix.lower() == ".zip":
    with zipfile.ZipFile(source) as archive:
        data = archive.read("bench_cases.json")
else:
    data = source.read_bytes()
if hashlib.sha256(data).hexdigest() != "a1dd3c31103cf52d6f7600fe863a31edb004388ee52ec6a0dd4087fb5ae03afa":
    raise ValueError("Unexpected bench_cases.json. Check the TUM revision and selection scripts.")
cases = json.loads(data)
selected = {x["N"]:x for x in cases if x["id"] in ("S10_filter_1010_deny-0009", "S10_filter_109_hull-0047")}
assert {k:len(v["rules"]) for k,v in selected.items()} == {256:244, 1024:753}
target = Path("cases.json")
payload = (json.dumps(selected, separators=(",", ":")) + "\n").encode()
if target.exists():
    if target.read_bytes().replace(b"\r\n", b"\n") != payload:
        raise ValueError(f"{target} already exists with different contents")
else:
    target.write_bytes(payload)
print("Verified", target)
