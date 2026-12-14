"""Independent package decoder, signature verification and transition consistency checks.
Run in the evidence directory with Python 3.12 and cryptography installed."""

import base64
import hashlib
import json
import struct
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

if not __debug__:
    raise RuntimeError("Run without -O.")


def read(p):
    return json.loads(Path(p).read_bytes())


def canonical(v):
    return json.dumps(v, ensure_ascii=False, separators=(",", ":")).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


profiles = read("profiles.json")
modes = ["pure_lookup", "ckpt_lookup", "strong", "cert", "light_freeze", "cert_freeze"]
arity = [4, 5, 7, 8, 6, 6]
keys = set()
signals = {}
for p in profiles:
    n, m, c = p["N"], p["mode"], p["circuit"]
    folder = Path("proofs") / c
    j = (folder / "step_0.json").read_bytes()
    obj = json.loads(j)
    assert canonical(obj) == j
    assert obj["relation"] == m and m in modes
    s = obj["signed_snapshot"]
    proof = obj["proof"]
    u = obj["publicSignals"]
    a, b, d = proof["pi_a"], proof["pi_b"], proof["pi_c"]
    coords = [*a[:2], *b[0], *b[1], *d[:2]]
    v = read(folder / "vk.json")
    assert (
        v["curve"] == proof["curve"] == "bn128"
        and v["protocol"] == proof["protocol"] == "groth16"
    )
    assert len(u) == arity[modes.index(m)] == v["nPublic"] == len(v["IC"]) - 1
    assert all(len(pt) == 3 and int(pt[2]) == 1 for pt in v["IC"])
    assert len({pt[0] for pt in v["IC"][1:]}) == len(u)
    vk_hash = sha(
        canonical(
            [
                v[t]
                for t in ("vk_alpha_1", "vk_beta_2", "vk_gamma_2", "vk_delta_2", "IC")
            ]
        )
    )
    assert vk_hash not in keys
    keys.add(vk_hash)
    md = read(folder / "metadata.json")
    assert md["N"] == n and md["mode"] == m and md["circuit"] == c
    assert md["sha256"]["vk.json"] == sha((folder / "vk.json").read_bytes())
    scope, ver, cfg, pol = [s[t] for t in ("scope", "ver", "cfg", "policy")]
    assert scope == u[0] == str(70000 + n) and pol == u[-1]
    if m in modes[:2]:
        assert u[1] == ver == "0" and u[2] == cfg
    else:
        assert u[2] == ver and int(ver) == int(u[1]) + 1
        assert u[5 if m in ("strong", "cert") else 4] == cfg
    signals[n, m] = u
    sig = base64.b64decode(s["signature"], validate=True)
    pub = load_pem_public_key((folder / "signer.pem").read_bytes())
    assert isinstance(pub, Ed25519PublicKey)
    message = canonical(["zkfw-m4/snapshot/v1", scope, ver, cfg, pol])
    pub.verify(sig, message)
    try:
        pub.verify(sig, canonical(["zkfw-m4/snapshot/v1", scope, ver, "0", pol]))
    except InvalidSignature:
        pass
    else:
        raise AssertionError("signature check")
    packed = (folder / "package.bin").read_bytes()
    assert packed[:2] == bytes([1, modes.index(m)]) and packed[258] == len(u)

    def to_int(k, buf=packed):
        return int.from_bytes(buf[k : k + 32], "big")

    assert [str(to_int(2 + 32 * i)) for i in range(8)] == coords
    assert [str(to_int(259 + 32 * i)) for i in range(len(u))] == u
    k = 259 + 32 * len(u)
    assert tuple(map(str, struct.unpack_from(">QQ", packed, k))) == (scope, ver)
    assert (
        str(to_int(k + 16)) == cfg
        and str(to_int(k + 48)) == pol
        and packed[k + 80 :] == sig
    )
    print(
        n, m, "binary", len(packed), "JSON", len(j), "signature and bindings verified"
    )
assert len(keys) == 16 and sum(len(u) for u in signals.values()) == 94
for n in (16, 64, 256):
    pure, ckpt, l, f = [
        signals[n, k] for k in ("pure_lookup", "ckpt_lookup", "strong", "light_freeze")
    ]
    assert len({u[-1] for (size, _), u in signals.items() if size == n}) == 1
    assert pure[2] == ckpt[2] == l[3] == f[3]
    assert l[4] == ckpt[3] and l[5] == f[4] and l[1:3] == f[1:3] == ["0", "1"]
    if n != 16:
        a, b = signals[n, "cert"], signals[n, "cert_freeze"]
        assert a[1:3] == b[1:3] == ["1", "2"] and a[3] == b[3] == l[5]
        assert a[4] == ckpt[3] and a[5] == b[4]
print(
    "PASS: 16 distinct verification keys, 16 valid signatures, 16 altered signed roots rejected. All encodings and predecessor roots match."
)
