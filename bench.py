"""What would quantum-resistant signatures cost Bitcoin?

Compares today's Schnorr (secp256k1) with NIST post-quantum signature schemes:
key/signature sizes, signing/verification speed, and the size and fee of a
standard 1-input / 2-output spend if each scheme replaced Schnorr.

The transaction model is a simplified BIP-360 (P2MR) style script-path spend:
witness = [signature, script(<pubkey> OP_CHECKSIG-like), control block].
"""

import os
import time

import oqs
from coincurve import PrivateKey

FEE_RATE = 10            # sat/vB, used for the fee column
BLOCK_WEIGHT = 4_000_000
MAX_ELEMENT = 520        # current consensus limit for a single stack element
RUNS = 50

SCHEMES = [
    "ML-DSA-44", "ML-DSA-65", "Falcon-512", "Falcon-1024",
    "SLH_DSA_PURE_SHA2_128S", "SLH_DSA_PURE_SHA2_128F",
]

# Non-witness bytes of a 1-in/2-out segwit v1 tx:
# version 4 + vin count 1 + input 41 + vout count 1 + 2 outputs x 43 + locktime 4
BASE_BYTES = 4 + 1 + 41 + 1 + 2 * 43 + 4


def varint(n: int) -> int:
    return 1 if n < 0xFD else 3 if n <= 0xFFFF else 5


def item(n: int) -> int:
    return varint(n) + n


def vbytes(witness_bytes: int) -> float:
    weight = BASE_BYTES * 4 + 2 + witness_bytes  # +2 = segwit marker/flag
    return weight / 4


def timeit(fn) -> float:
    t = time.perf_counter()
    for _ in range(RUNS):
        fn()
    return (time.perf_counter() - t) / RUNS * 1e3  # ms


def schnorr_row(msg: bytes) -> dict:
    sk = PrivateKey()
    pk = sk.public_key_xonly
    sig = sk.sign_schnorr(msg)
    # key-path spend: witness = [sig]
    wit = 1 + item(len(sig))
    return dict(name="Schnorr (today)", pk=32, sig=len(sig),
                sign=timeit(lambda: sk.sign_schnorr(msg)),
                verify=timeit(lambda: pk.verify(sig, msg)),
                vb=vbytes(wit))


def pq_row(alg: str, msg: bytes) -> dict:
    with oqs.Signature(alg) as s:
        pk = s.generate_keypair()
        sig = s.sign(msg)
        script = item(len(pk)) + 1           # <pubkey> OP_CHECKSIG-like
        control = 1                          # single leaf: leaf version byte only
        wit = 1 + item(len(sig)) + item(script) + item(control)
        with oqs.Signature(alg) as v:
            verify = timeit(lambda: v.verify(msg, sig, pk))
        return dict(name=alg.replace("SLH_DSA_PURE_SHA2_", "SLH-DSA-"),
                    pk=len(pk), sig=len(sig),
                    sign=timeit(lambda: s.sign(msg)), verify=verify,
                    vb=vbytes(wit), too_big=max(len(pk), len(sig)) > MAX_ELEMENT)


def main() -> None:
    msg = os.urandom(32)  # a sighash
    rows = [schnorr_row(msg)] + [pq_row(a, msg) for a in SCHEMES]
    base = rows[0]["vb"]

    hdr = (f"{'scheme':<18}{'pubkey B':>9}{'sig B':>8}{'sign ms':>9}{'verify ms':>10}"
           f"{'tx vB':>8}{'x size':>7}{'fee sat':>9}{'tx/block':>9}  note")
    print(hdr)
    print("-" * len(hdr))
    for r in rows:
        note = "exceeds 520 B element limit" if r.get("too_big") else ""
        print(f"{r['name']:<18}{r['pk']:>9}{r['sig']:>8}{r['sign']:>9.3f}{r['verify']:>10.3f}"
              f"{r['vb']:>8.0f}{r['vb'] / base:>7.1f}{r['vb'] * FEE_RATE:>9.0f}"
              f"{BLOCK_WEIGHT // int(r['vb'] * 4):>9}  {note}")
    print(f"\nFee at {FEE_RATE} sat/vB. tx/block = how many such spends fit in one block.")


if __name__ == "__main__":
    main()
