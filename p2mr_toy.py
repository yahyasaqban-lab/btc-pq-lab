"""Toy BIP-360 (Pay to Merkle Root, P2MR) address and spend.

A teaching model of the draft, NOT consensus code and NOT for real funds:
- The output commits only to a Merkle root of scripts (no exposed key path),
  as segwit version 2: scriptPubKey = OP_2 <32-byte root>, bech32m address.
- Each leaf is a script with a post-quantum key. The opcodes used here
  (OP_CHECKSIG_MLDSA, OP_CHECKSIG_SLHDSA) do NOT exist; the draft leaves
  post-quantum signature opcodes to a separate BIP.
- The sighash is a simplified stand-in for BIP-341's.

The tree has two leaves: an ML-DSA-44 key for everyday spends and an
SLH-DSA-128s backup key (hash-based, the most conservative assumption).
"""

import hashlib

import oqs

LEAF_VERSION = 0xC0
OP_CHECKSIG_MLDSA = 0xB3   # placeholder opcode numbers (OP_NOP4/OP_NOP5 slots)
OP_CHECKSIG_SLHDSA = 0xB4
OPCODES = {OP_CHECKSIG_MLDSA: "ML-DSA-44", OP_CHECKSIG_SLHDSA: "SLH_DSA_PURE_SHA2_128S"}


# --- hashing (BIP-340/341 tagged hashes) ------------------------------------
def tagged_hash(tag: str, data: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")


def push(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    return b"\x4d" + n.to_bytes(2, "little") + data  # OP_PUSHDATA2 (up to 65535)


def leaf_hash(script: bytes) -> bytes:
    return tagged_hash("TapLeaf", bytes([LEAF_VERSION]) + compact_size(len(script)) + script)


def branch_hash(a: bytes, b: bytes) -> bytes:
    return tagged_hash("TapBranch", min(a, b) + max(a, b))


# --- bech32m (BIP-350 reference algorithm) -----------------------------------
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def _hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frombits, tobits):
    acc, bits, ret, maxv = 0, 0, [], (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def segwit_address(hrp: str, version: int, program: bytes) -> str:
    data = [version] + _convertbits(program, 8, 5)
    pm = _polymod(_hrp_expand(hrp) + data + [0] * 6) ^ 0x2BC830A3
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in data + checksum)


# --- wallet side --------------------------------------------------------------
def make_leaf(alg: str, opcode: int):
    signer = oqs.Signature(alg)
    pk = signer.generate_keypair()
    return {"alg": alg, "signer": signer, "script": push(pk) + bytes([opcode])}


def sighash(tx: bytes, root: bytes, leaf: bytes) -> bytes:
    return tagged_hash("ToyP2MRSighash", tx + root + leaf)


def spend(leaves, use: int, tx: bytes, root: bytes):
    """Build the witness stack for spending through leaf `use`."""
    leaf = leaves[use]
    sibling = leaf_hash(leaves[1 - use]["script"])
    sig = leaf["signer"].sign(sighash(tx, root, leaf_hash(leaf["script"])))
    control = bytes([LEAF_VERSION]) + sibling  # no internal key: P2MR has no key path
    return [sig, leaf["script"], control]


# --- node side ----------------------------------------------------------------
def verify(script_pubkey: bytes, witness, tx: bytes, sighash_fn=None) -> bool:
    sig, script, control = witness
    assert script_pubkey[0] == 0x52 and script_pubkey[1] == 32, "not OP_2 <32 bytes>"
    root = script_pubkey[2:]
    # 1. Merkle proof: the revealed script must be committed to by the output
    h = leaf_hash(script)
    for i in range(1, len(control), 32):
        h = branch_hash(h, control[i:i + 32])
    if h != root:
        return False
    # 2. Execute the toy script: <pubkey> OP_CHECKSIG_<scheme>
    opcode, body = script[-1], script[:-1]
    off = {0x4C: 2, 0x4D: 3}.get(body[0], 1)
    pk = body[off:]
    with oqs.Signature(OPCODES[opcode]) as v:
        msg = (sighash_fn or sighash)(tx, root, leaf_hash(script))
        return v.verify(msg, sig, pk)


def main() -> None:
    leaves = [make_leaf("ML-DSA-44", OP_CHECKSIG_MLDSA),
              make_leaf("SLH_DSA_PURE_SHA2_128S", OP_CHECKSIG_SLHDSA)]
    root = branch_hash(leaf_hash(leaves[0]["script"]), leaf_hash(leaves[1]["script"]))
    spk = bytes([0x52, 32]) + root
    print("Merkle root:   ", root.hex())
    print("scriptPubKey:  ", spk.hex())
    print("signet address:", segwit_address("tb", 2, root))
    print("No public key is visible on-chain until a leaf is spent.\n")

    tx = b"toy unsigned transaction bytes"
    for i, leaf in enumerate(leaves):
        w = spend(leaves, i, tx, root)
        size = sum(len(x) for x in w)
        print(f"Spend via {leaf['alg']:<24} witness {size:>6} B  -> valid: {verify(spk, w, tx)}")

    # Tamper tests
    w = spend(leaves, 0, tx, root)
    print("\nWrong transaction           -> valid:", verify(spk, w, b"different tx"))
    bad = bytearray(w[0]); bad[0] ^= 1
    print("Corrupted signature         -> valid:", verify(spk, [bytes(bad), w[1], w[2]], tx))
    other = make_leaf("ML-DSA-44", OP_CHECKSIG_MLDSA)
    print("Script not in the tree      -> valid:", verify(spk, [w[0], other["script"], w[2]], tx))
    print("\nNote: the ML-DSA key and both signatures exceed today's 520-byte stack"
          " element limit; a real soft fork must lift it for these opcodes.")


if __name__ == "__main__":
    main()
