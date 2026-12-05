"""Spend test vectors for P2MR with OP_CHECKSIG_MLDSA (leaf version 0xc2).

Writes vectors/p2mr_mldsa_spend.json: complete signed transactions, the
outputs they spend, and the result a node implementing the draft must give.
Errors are named after Bitcoin Inquisition's ScriptError values without the
SCRIPT_ERR_ prefix. Signatures are randomized, so each run writes different
(equally valid) vectors.

Usage: uv run python make_mldsa_spend_vectors.py
"""

import json

import oqs

from p2mr_toy import branch_hash, compact_size, push, tagged_hash
from p2mr_tx import SIGHASH_ALL, SIGHASH_DEFAULT, Tx, TxIn, TxOut, bip341_script_sighash, sha256

LEAF_PQ, LEAF_TAPSCRIPT = 0xC2, 0xC0
KEY_VERSION_SCHNORR, KEY_VERSION_MLDSA = 0, 2
OP_CHECKSIG, OP_CHECKSIG_MLDSA, OP_RETURN = 0xAC, 0xC4, 0x6A
AMOUNT = 100_000


def leaf_hash(version: int, script: bytes) -> bytes:
    return tagged_hash("TapLeaf", bytes([version]) + compact_size(len(script)) + script)


def main() -> None:
    signer = oqs.Signature("ML-DSA-44")
    pk = signer.generate_keypair()
    sibling_script = push(sha256(b"sibling key")) + bytes([OP_CHECKSIG])
    sibling = leaf_hash(LEAF_TAPSCRIPT, sibling_script)

    def spend(description, *, script=None, leaf_version=LEAF_PQ, sign_leaf_version=None,
              key_version=KEY_VERSION_MLDSA, hash_type=SIGHASH_DEFAULT, sig_edit=None,
              control_edit=None, tx_edit=None, depth_zero=False, result="OK"):
        script = script if script is not None else push(pk) + bytes([OP_CHECKSIG_MLDSA])
        lh = leaf_hash(leaf_version, script)
        root = lh if depth_zero else branch_hash(lh, sibling)
        spk = bytes([0x52, 32]) + root
        spent = [TxOut(AMOUNT, spk)]
        tx = Tx(vin=[TxIn(sha256(b"p2mr mldsa vector funding"), 0)],
                vout=[TxOut(AMOUNT - 3_000, bytes([0x51, 32]) + sha256(b"recipient"))])
        signed_leaf = leaf_hash(sign_leaf_version or leaf_version, script)
        msg = bip341_script_sighash(tx, 0, spent, signed_leaf, key_version, hash_type)
        sig = signer.sign(msg) + (bytes([hash_type]) if hash_type != SIGHASH_DEFAULT else b"")
        if sig_edit:
            sig = sig_edit(sig)
        control = bytes([leaf_version | 1]) + (b"" if depth_zero else sibling)
        if control_edit:
            control = control_edit(control)
        tx.vin[0].witness = [script, control] if depth_zero else [sig, script, control]
        if tx_edit:
            tx_edit(tx)
        return {"description": description,
                "tx": tx.ser().hex(),
                "prevouts": [{"amount": o.value, "scriptPubKey": o.script_pubkey.hex()} for o in spent],
                "index": 0,
                "result": result}

    def short_key_script():
        return push(pk[:-1]) + bytes([OP_CHECKSIG_MLDSA])

    vectors = [
        spend("valid: ML-DSA-44 leaf at depth 1, SIGHASH_DEFAULT (2420-byte signature)"),
        spend("valid: SIGHASH_ALL (2421-byte signature ending in 0x01)", hash_type=SIGHASH_ALL),
        spend("valid (consensus only, non-standard): depth-zero leaf succeeds without executing (BIP 360), even an OP_RETURN script",
              script=bytes([OP_RETURN]), depth_zero=True),
        spend("invalid: output amount changed after signing", result="MLDSA_SIG",
              tx_edit=lambda tx: setattr(tx.vout[0], "value", tx.vout[0].value - 1)),
        spend("invalid: signed with key_version 0 (Schnorr domain) instead of 2", result="MLDSA_SIG",
              key_version=KEY_VERSION_SCHNORR),
        spend("invalid: signed over the tapleaf hash for leaf version 0xc0 instead of 0xc2", result="MLDSA_SIG",
              sign_leaf_version=LEAF_TAPSCRIPT),
        spend("invalid: one bit of the signature flipped", result="MLDSA_SIG",
              sig_edit=lambda s: s[:10] + bytes([s[10] ^ 1]) + s[11:]),
        spend("invalid: signature one byte short (2419 bytes)", result="MLDSA_SIG_SIZE",
              sig_edit=lambda s: s[:-1]),
        spend("invalid: 2421-byte signature with explicit hash type 0x00", result="MLDSA_SIG_HASHTYPE",
              sig_edit=lambda s: s + b"\x00"),
        spend("invalid: empty signature makes OP_CHECKSIG_MLDSA push false", result="EVAL_FALSE",
              sig_edit=lambda s: b""),
        spend("invalid: 1311-byte public key", result="MLDSA_PUBKEY_SIZE", script=short_key_script()),
        spend("invalid: same leaf under leaf version 0xc0 (520-byte element limit)", result="PUSH_SIZE",
              leaf_version=LEAF_TAPSCRIPT),
        spend("invalid: control byte low bit clear (BIP 360 requires 1)", result="P2MR_CONTROL_PARITY",
              control_edit=lambda c: bytes([c[0] & 0xFE]) + c[1:]),
        spend("invalid: wrong sibling hash in the control block", result="WITNESS_PROGRAM_MISMATCH",
              control_edit=lambda c: c[:1] + bytes(32)),
    ]
    doc = {"comment": "P2MR + OP_CHECKSIG_MLDSA spend vectors. Verify input `index` of `tx` against `prevouts` "
                      "with P2SH, WITNESS, TAPROOT and P2MR consensus rules; `result` is OK or the expected script error.",
           "vectors": vectors}
    with open("vectors/p2mr_mldsa_spend.json", "w") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    print(f"wrote {len(vectors)} vectors to vectors/p2mr_mldsa_spend.json")


if __name__ == "__main__":
    main()
