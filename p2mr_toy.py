"""Toy BIP-360 (Pay to Merkle Root, P2MR) address and spend.

A teaching model of the draft (tracking BIP-360 0.13.0), NOT consensus code and
NOT for real funds:
- The output commits only to a Merkle root of scripts (no exposed key path),
  as segwit version 2: scriptPubKey = OP_2 <32-byte root>, bech32m address.
- Control blocks set the low bit (leaf_version | 1) per BIP-360.
- Each leaf is a script with a post-quantum key. The SLH-DSA opcode here is a
  placeholder; OP_CHECKSIG_MLDSA (0xc4) matches the Inquisition prototype.
- The sighash is a simplified stand-in for BIP-341's (see p2mr_tx.py for the
  real BIP-341/342 script-path sighash).

The tree has two leaves: an ML-DSA-44 key for everyday spends and an
SLH-DSA-128s backup key (hash-based, the most conservative assumption).
"""

import oqs

from btc_pq import LEAF_PQ, OP_CHECKSIG_MLDSA
from btc_pq.p2mr import (
    branch_hash,
    compact_size,
    control_block,
    leaf_hash as _leaf_hash,
    p2mr_script_pubkey,
    push_data as push,
    segwit_address,
    tagged_hash,
    verify_merkle_proof,
)

LEAF_VERSION = LEAF_PQ
OP_CHECKSIG_SLHDSA = 0xB4  # placeholder opcode (OP_NOP5 slot)
OPCODES = {OP_CHECKSIG_MLDSA: "ML-DSA-44", OP_CHECKSIG_SLHDSA: "SLH_DSA_PURE_SHA2_128S"}


def leaf_hash(script: bytes, version: int = LEAF_VERSION) -> bytes:
    return _leaf_hash(version, script)


# --- wallet side --------------------------------------------------------------
def make_leaf(alg: str, opcode: int) -> dict:
    signer = oqs.Signature(alg)
    pk = signer.generate_keypair()
    return {"alg": alg, "signer": signer, "script": push(pk) + bytes([opcode])}


def sighash(tx: bytes, root: bytes, leaf: bytes) -> bytes:
    return tagged_hash("ToyP2MRSighash", tx + root + leaf)


def spend(leaves: list[dict], use: int, tx: bytes, root: bytes) -> list[bytes]:
    """Build the witness stack for spending through leaf `use`."""
    leaf = leaves[use]
    lh = leaf_hash(leaf["script"])
    path = [] if len(leaves) == 1 else [leaf_hash(leaves[1 - use]["script"])]
    sig = leaf["signer"].sign(sighash(tx, root, lh))
    control = control_block(LEAF_VERSION, path)  # BIP-360: low bit set, no internal key
    return [sig, leaf["script"], control]


# --- node side ----------------------------------------------------------------
def verify(script_pubkey: bytes, witness: list[bytes], tx: bytes, sighash_fn=None) -> bool:
    sig, script, control = witness
    if len(script_pubkey) != 34 or script_pubkey[0] != 0x52 or script_pubkey[1] != 32:
        return False
    root = script_pubkey[2:]
    # 1. Control block parity + Merkle proof
    ok, _, leaf_ver = verify_merkle_proof(root, script, control)
    if not ok:
        return False
    # 2. Execute the toy script: <pubkey> OP_CHECKSIG_<scheme>
    opcode, body = script[-1], script[:-1]
    if opcode not in OPCODES:
        return False
    off = {0x4C: 2, 0x4D: 3}.get(body[0], 1)
    pk = body[off:]
    with oqs.Signature(OPCODES[opcode]) as v:
        msg = (sighash_fn or sighash)(tx, root, _leaf_hash(leaf_ver, script))
        return bool(v.verify(msg, sig, pk))


def main() -> None:
    leaves = [
        make_leaf("ML-DSA-44", OP_CHECKSIG_MLDSA),
        make_leaf("SLH_DSA_PURE_SHA2_128S", OP_CHECKSIG_SLHDSA),
    ]
    root = branch_hash(leaf_hash(leaves[0]["script"]), leaf_hash(leaves[1]["script"]))
    spk = p2mr_script_pubkey(root)
    print("Merkle root:   ", root.hex())
    print("scriptPubKey:  ", spk.hex())
    print("signet address:", segwit_address("tb", 2, root))
    print("No public key is visible on-chain until a leaf is spent.\n")

    tx = b"toy unsigned transaction bytes"
    for i, leaf in enumerate(leaves):
        w = spend(leaves, i, tx, root)
        size = sum(len(x) for x in w)
        print(f"Spend via {leaf['alg']:<24} witness {size:>6} B  -> valid: {verify(spk, w, tx)}")

    # BIP-360 0.13.0: single-leaf (depth-zero) tree executes its script normally
    single_root = leaf_hash(leaves[0]["script"])
    single_spk = p2mr_script_pubkey(single_root)
    w_single = spend([leaves[0]], 0, tx, single_root)
    print(f"Single-leaf ML-DSA-44 (0.13.0)     witness {sum(len(x) for x in w_single):>6} B"
          f"  -> valid: {verify(single_spk, w_single, tx)}")

    # Tamper tests
    w = spend(leaves, 0, tx, root)
    print("\nWrong transaction           -> valid:", verify(spk, w, b"different tx"))
    bad = bytearray(w[0])
    bad[0] ^= 1
    print("Corrupted signature         -> valid:", verify(spk, [bytes(bad), w[1], w[2]], tx))
    bad_ctrl = bytes([w[2][0] & 0xFE]) + w[2][1:]
    print("Control parity bit cleared  -> valid:", verify(spk, [w[0], w[1], bad_ctrl], tx))
    other = make_leaf("ML-DSA-44", OP_CHECKSIG_MLDSA)
    print("Script not in the tree      -> valid:", verify(spk, [w[0], other["script"], w[2]], tx))


if __name__ == "__main__":
    main()
