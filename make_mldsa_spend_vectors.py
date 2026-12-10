"""Spend test vectors for P2MR with OP_CHECKSIG_MLDSA (BIP-360 0.13.0).

Writes two vector sets:
- vectors/p2mr_mldsa_spend.json: core OP_CHECKSIG_MLDSA (leaf 0xc2) spend vectors
  covering BIP-360 0.13.0 depth-0 execution, depth-1 and depth-2 Merkle paths,
  SIGHASH_DEFAULT/ALL/NONE/SINGLE/ANYONECANPAY, domain separation, size bounds,
  and control-block parity.
- vectors/p2mr_mldsa_extended.json: extended vectors for Option B chunked
  OP_CHECKSIG_MLDSA_CHUNKED (0xc5 under leaf 0xc0), PQ_CSFS (OP_CHECKSIGFROMSTACK
  with ML-DSA-44 and ctx="bitcoin/csfs"), validation weight budget boundary, and
  OP_INTERNALKEY rejection in P2MR.

Errors are named after Bitcoin Inquisition's ScriptError values without the
SCRIPT_ERR_ prefix. ML-DSA signatures are randomized, so each run writes fresh
(equally valid) vectors.

Usage:
  uv run python make_mldsa_spend_vectors.py
  uv run python make_mldsa_spend_vectors.py --core-only
"""

import argparse
import json

import oqs

from btc_pq import (
    CSFS_MLDSA_CONTEXT,
    KEY_VERSION_MLDSA,
    KEY_VERSION_SCHNORR,
    LEAF_PQ,
    LEAF_TAPSCRIPT,
    MLDSA44_ALG,
    OP_2DUP,
    OP_CHECKSIG,
    OP_CHECKSIGFROMSTACK,
    OP_CHECKSIG_MLDSA,
    OP_CHECKSIG_MLDSA_CHUNKED,
    OP_DROP,
    OP_INTERNALKEY,
    OP_RETURN,
    OP_VERIFY,
)
from btc_pq.p2mr import (
    branch_hash,
    control_block,
    encode_script_num,
    leaf_hash,
    mldsa_chunked_script,
    mldsa_chunked_witness,
    p2mr_script_pubkey,
    push_data,
    push_int,
    sha256,
)
from btc_pq.tx import (
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_DEFAULT,
    SIGHASH_NONE,
    SIGHASH_SINGLE,
    Tx,
    TxIn,
    TxOut,
    bip341_script_sighash,
)

AMOUNT = 100_000
PAYEE_SPK = bytes([0x51, 32]) + sha256(b"recipient")
CHANGE_SPK = bytes([0x51, 32]) + sha256(b"change")


def _vector(description: str, tx: Tx, spent: list[TxOut], result: str = "OK", index: int = 0) -> dict:
    return {
        "description": description,
        "tx": tx.ser().hex(),
        "prevouts": [{"amount": o.value, "scriptPubKey": o.script_pubkey.hex()} for o in spent],
        "index": index,
        "result": result,
    }


def build_core_vectors(signer: oqs.Signature, pk: bytes) -> list[dict]:
    sibling_script = push_data(sha256(b"sibling key")) + bytes([OP_CHECKSIG])
    sibling = leaf_hash(LEAF_TAPSCRIPT, sibling_script)
    uncle_script = push_data(sha256(b"uncle key")) + bytes([OP_CHECKSIG])
    uncle = leaf_hash(LEAF_TAPSCRIPT, uncle_script)

    def spend(
        description: str,
        *,
        script: bytes | None = None,
        leaf_version: int = LEAF_PQ,
        sign_leaf_version: int | None = None,
        key_version: int = KEY_VERSION_MLDSA,
        hash_type: int = SIGHASH_DEFAULT,
        sig_edit=None,
        control_edit=None,
        tx_edit=None,
        depth: int = 1,
        with_sig: bool = True,
        extra_vout: bool = False,
        extra_vin: bool = False,
        result: str = "OK",
    ) -> dict:
        script = script if script is not None else push_data(pk) + bytes([OP_CHECKSIG_MLDSA])
        lh = leaf_hash(leaf_version, script)
        if depth == 0:
            root, path = lh, []
        elif depth == 1:
            root, path = branch_hash(lh, sibling), [sibling]
        elif depth == 2:
            sub = branch_hash(lh, sibling)
            root, path = branch_hash(sub, uncle), [sibling, uncle]
        else:
            raise ValueError(f"unsupported depth {depth}")

        spk = p2mr_script_pubkey(root)
        vin = [TxIn(sha256(b"p2mr mldsa vector funding"), 0)]
        spent = [TxOut(AMOUNT, spk)]
        if extra_vin:
            vin.append(TxIn(sha256(b"second input funding"), 1))
            spent.append(TxOut(50_000, PAYEE_SPK))

        vout = [TxOut(AMOUNT - 3_000, PAYEE_SPK)]
        if extra_vout:
            vout.append(TxOut(10_000, CHANGE_SPK))

        tx = Tx(vin=vin, vout=vout)
        signed_leaf = leaf_hash(sign_leaf_version or leaf_version, script)
        msg = bip341_script_sighash(tx, 0, spent, signed_leaf, key_version, hash_type)
        sig = signer.sign(msg) + (bytes([hash_type]) if hash_type != SIGHASH_DEFAULT else b"")
        if sig_edit:
            sig = sig_edit(sig)

        ctrl = control_block(leaf_version, path)
        if control_edit:
            ctrl = control_edit(ctrl)

        tx.vin[0].witness = ([sig, script, ctrl] if with_sig else [script, ctrl])
        if tx_edit:
            tx_edit(tx)
        return _vector(description, tx, spent, result=result, index=0)

    short_key_script = push_data(pk[:-1]) + bytes([OP_CHECKSIG_MLDSA])

    return [
        spend("valid: ML-DSA-44 leaf at depth 1, SIGHASH_DEFAULT (2420-byte signature)"),
        spend("valid: SIGHASH_ALL (2421-byte signature ending in 0x01)", hash_type=SIGHASH_ALL),
        spend(
            "valid: SIGHASH_NONE (2421-byte signature ending in 0x02); modifying outputs stays valid",
            hash_type=SIGHASH_NONE,
            tx_edit=lambda tx: setattr(tx.vout[0], "value", tx.vout[0].value - 500),
        ),
        spend(
            "valid: SIGHASH_SINGLE (2421-byte signature ending in 0x03); modifying other output stays valid",
            hash_type=SIGHASH_SINGLE,
            extra_vout=True,
            tx_edit=lambda tx: setattr(tx.vout[1], "value", tx.vout[1].value - 500),
        ),
        spend(
            "valid: SIGHASH_ALL|ANYONECANPAY (0x81) with a second input",
            hash_type=SIGHASH_ALL | SIGHASH_ANYONECANPAY,
            extra_vin=True,
        ),
        spend(
            "valid: BIP-360 0.13.0 depth-zero single-leaf ML-DSA-44 spend executes normally",
            depth=0,
        ),
        spend(
            "valid: ML-DSA-44 leaf at depth 2 (3-leaf Merkle tree)",
            depth=2,
        ),
        spend(
            "invalid: BIP-360 0.13.0 depth-zero OP_RETURN executes and fails (unlike 0.12.0 auto-success)",
            script=bytes([OP_RETURN]),
            depth=0,
            with_sig=False,
            result="OP_RETURN",
        ),
        spend(
            "invalid: output amount changed after signing",
            result="MLDSA_SIG",
            tx_edit=lambda tx: setattr(tx.vout[0], "value", tx.vout[0].value - 1),
        ),
        spend(
            "invalid: signed with key_version 0 (Schnorr domain) instead of 2",
            result="MLDSA_SIG",
            key_version=KEY_VERSION_SCHNORR,
        ),
        spend(
            "invalid: signed over the tapleaf hash for leaf version 0xc0 instead of 0xc2",
            result="MLDSA_SIG",
            sign_leaf_version=LEAF_TAPSCRIPT,
        ),
        spend(
            "invalid: one bit of the signature flipped",
            result="MLDSA_SIG",
            sig_edit=lambda s: s[:10] + bytes([s[10] ^ 1]) + s[11:],
        ),
        spend(
            "invalid: signature one byte short (2419 bytes)",
            result="MLDSA_SIG_SIZE",
            sig_edit=lambda s: s[:-1],
        ),
        spend(
            "invalid: 2421-byte signature with explicit hash type 0x00",
            result="MLDSA_SIG_HASHTYPE",
            sig_edit=lambda s: s + b"\x00",
        ),
        spend(
            "invalid: empty signature makes OP_CHECKSIG_MLDSA push false",
            result="EVAL_FALSE",
            sig_edit=lambda s: b"",
        ),
        spend(
            "invalid: 1311-byte public key",
            result="MLDSA_PUBKEY_SIZE",
            script=short_key_script,
        ),
        spend(
            "invalid: same leaf under leaf version 0xc0 (520-byte element limit)",
            result="PUSH_SIZE",
            leaf_version=LEAF_TAPSCRIPT,
        ),
        spend(
            "invalid: control byte low bit clear (BIP 360 requires 1)",
            result="P2MR_CONTROL_PARITY",
            control_edit=lambda c: bytes([c[0] & 0xFE]) + c[1:],
        ),
        spend(
            "invalid: wrong sibling hash in the control block",
            result="WITNESS_PROGRAM_MISMATCH",
            control_edit=lambda c: c[:1] + bytes(32),
        ),
    ]


def build_extended_vectors(signer: oqs.Signature, pk: bytes) -> list[dict]:
    """Extended vectors: Option B chunked (0xc5), PQ_CSFS (0xcc), weight budget, OP_INTERNALKEY."""
    vectors: list[dict] = []
    prev_txid = sha256(b"p2mr extended vector funding")

    # 1. Option B: OP_CHECKSIG_MLDSA_CHUNKED (0xc5) under standard leaf 0xc0
    chunked_script = mldsa_chunked_script(pk)
    chunked_lh = leaf_hash(LEAF_TAPSCRIPT, chunked_script)
    chunked_spk = p2mr_script_pubkey(chunked_lh)
    chunked_spent = [TxOut(AMOUNT, chunked_spk)]

    tx_b = Tx(vin=[TxIn(prev_txid, 0)], vout=[TxOut(AMOUNT - 3_000, PAYEE_SPK)])
    msg_b = bip341_script_sighash(tx_b, 0, chunked_spent, chunked_lh, KEY_VERSION_MLDSA)
    sig_b = signer.sign(msg_b)
    tx_b.vin[0].witness = [*mldsa_chunked_witness(sig_b), chunked_script, control_block(LEAF_TAPSCRIPT)]
    vectors.append(_vector("valid (Option B): OP_CHECKSIG_MLDSA_CHUNKED under leaf 0xc0", tx_b, chunked_spent))

    # Option B empty signature (n=0) pushes false -> EVAL_FALSE
    tx_b_empty = Tx(vin=[TxIn(prev_txid, 0)], vout=[TxOut(AMOUNT - 3_000, PAYEE_SPK)])
    tx_b_empty.vin[0].witness = [b"", chunked_script, control_block(LEAF_TAPSCRIPT)]
    vectors.append(_vector(
        "invalid (Option B): empty chunked signature (n=0) pushes false",
        tx_b_empty,
        chunked_spent,
        result="EVAL_FALSE",
    ))

    # Option B non-canonical chunking (first chunk 519 bytes instead of 520) -> MLDSA_CHUNK_SIZE
    tx_b_noncanon = Tx(vin=[TxIn(prev_txid, 0)], vout=[TxOut(AMOUNT - 3_000, PAYEE_SPK)])
    msg_nc = bip341_script_sighash(tx_b_noncanon, 0, chunked_spent, chunked_lh, KEY_VERSION_MLDSA)
    sig_nc = signer.sign(msg_nc)
    bad_chunks = [sig_nc[:519], sig_nc[519:1039], sig_nc[1039:1559], sig_nc[1559:2079], sig_nc[2079:]]
    tx_b_noncanon.vin[0].witness = [
        *bad_chunks,
        encode_script_num(len(bad_chunks)),
        chunked_script,
        control_block(LEAF_TAPSCRIPT),
    ]
    vectors.append(_vector(
        "invalid (Option B): non-canonical signature chunk (519 B instead of 520 B)",
        tx_b_noncanon,
        chunked_spent,
        result="MLDSA_CHUNK_SIZE",
    ))

    # 2. PQ_CSFS: OP_CHECKSIGFROMSTACK (0xcc) with ML-DSA-44 and ctx="bitcoin/csfs"
    csfs_msg = b"oracle attestation: btc/usd=100000"
    csfs_script = push_data(csfs_msg) + push_data(pk) + bytes([OP_CHECKSIGFROMSTACK])
    csfs_lh = leaf_hash(LEAF_PQ, csfs_script)
    csfs_spk = p2mr_script_pubkey(csfs_lh)
    csfs_spent = [TxOut(AMOUNT, csfs_spk)]

    tx_csfs = Tx(vin=[TxIn(prev_txid, 0)], vout=[TxOut(AMOUNT - 3_000, PAYEE_SPK)])
    csfs_sig = signer.sign_with_ctx_str(csfs_msg, CSFS_MLDSA_CONTEXT)
    tx_csfs.vin[0].witness = [csfs_sig, csfs_script, control_block(LEAF_PQ)]
    vectors.append(_vector(
        'valid (PQ_CSFS): OP_CHECKSIGFROMSTACK ML-DSA-44 with ctx="bitcoin/csfs"',
        tx_csfs,
        csfs_spent,
    ))

    # PQ_CSFS domain separation: empty-context signature rejected by CSFS
    tx_csfs_noctx = Tx(vin=[TxIn(prev_txid, 0)], vout=[TxOut(AMOUNT - 3_000, PAYEE_SPK)])
    plain_sig = signer.sign(csfs_msg)
    tx_csfs_noctx.vin[0].witness = [plain_sig, csfs_script, control_block(LEAF_PQ)]
    vectors.append(_vector(
        'invalid (PQ_CSFS): empty-context signature fails CSFS (requires ctx="bitcoin/csfs")',
        tx_csfs_noctx,
        csfs_spent,
        result="MLDSA_SIG",
    ))

    # PQ_CSFS domain separation reverse: CSFS signature over tx sighash rejected by OP_CHECKSIG_MLDSA
    mldsa_script = push_data(pk) + bytes([OP_CHECKSIG_MLDSA])
    mldsa_lh = leaf_hash(LEAF_PQ, mldsa_script)
    mldsa_spk = p2mr_script_pubkey(mldsa_lh)
    mldsa_spent = [TxOut(AMOUNT, mldsa_spk)]
    tx_swap = Tx(vin=[TxIn(prev_txid, 0)], vout=[TxOut(AMOUNT - 3_000, PAYEE_SPK)])
    tx_sighash = bip341_script_sighash(tx_swap, 0, mldsa_spent, mldsa_lh, KEY_VERSION_MLDSA)
    csfs_over_sighash = signer.sign_with_ctx_str(tx_sighash, CSFS_MLDSA_CONTEXT)
    tx_swap.vin[0].witness = [csfs_over_sighash, mldsa_script, control_block(LEAF_PQ)]
    vectors.append(_vector(
        'invalid (domain separation): CSFS signature (ctx="bitcoin/csfs") over sighash rejected by OP_CHECKSIG_MLDSA',
        tx_swap,
        mldsa_spent,
        result="MLDSA_SIG",
    ))

    # PQ_CSFS forbids trailing hashtype byte (2421 bytes)
    tx_csfs_ht = Tx(vin=[TxIn(prev_txid, 0)], vout=[TxOut(AMOUNT - 3_000, PAYEE_SPK)])
    tx_csfs_ht.vin[0].witness = [csfs_sig + b"\x01", csfs_script, control_block(LEAF_PQ)]
    vectors.append(_vector(
        "invalid (PQ_CSFS): 2421-byte signature rejected (CSFS has no hashtype byte)",
        tx_csfs_ht,
        csfs_spent,
        result="MLDSA_SIG_SIZE",
    ))

    # 3. Validation weight budget boundary: repeated OP_2DUP OP_CHECKSIG_MLDSA OP_VERIFY
    # Witness is ~3,800 B -> budget = floor((~3800 + 50) / 100) = 38 checks.
    # 38 checks fit cleanly; 39 checks exceed validation weight budget!
    def weight_script(reps: int) -> bytes:
        # Stack starts with [sig]; push pk -> [sig, pk]; repeat (reps-1) times: 2DUP CHECKSIG_MLDSA VERIFY; final CHECKSIG_MLDSA
        return (
            push_data(pk)
            + bytes([OP_2DUP, OP_CHECKSIG_MLDSA, OP_VERIFY]) * (reps - 1)
            + bytes([OP_CHECKSIG_MLDSA])
        )

    w_ok_script = weight_script(38)
    w_ok_lh = leaf_hash(LEAF_PQ, w_ok_script)
    w_ok_spk = p2mr_script_pubkey(w_ok_lh)
    w_ok_spent = [TxOut(AMOUNT, w_ok_spk)]
    tx_w_ok = Tx(vin=[TxIn(prev_txid, 0)], vout=[TxOut(AMOUNT - 3_000, PAYEE_SPK)])
    sig_w_ok = signer.sign(bip341_script_sighash(tx_w_ok, 0, w_ok_spent, w_ok_lh, KEY_VERSION_MLDSA))
    tx_w_ok.vin[0].witness = [sig_w_ok, w_ok_script, control_block(LEAF_PQ)]
    vectors.append(_vector(
        "valid (weight budget): 38 ML-DSA checks fit within witness_size + 50 budget at weight 100",
        tx_w_ok,
        w_ok_spent,
    ))

    w_over_script = weight_script(40)
    w_over_lh = leaf_hash(LEAF_PQ, w_over_script)
    w_over_spk = p2mr_script_pubkey(w_over_lh)
    w_over_spent = [TxOut(AMOUNT, w_over_spk)]
    tx_w_over = Tx(vin=[TxIn(prev_txid, 0)], vout=[TxOut(AMOUNT - 3_000, PAYEE_SPK)])
    sig_w_over = signer.sign(bip341_script_sighash(tx_w_over, 0, w_over_spent, w_over_lh, KEY_VERSION_MLDSA))
    tx_w_over.vin[0].witness = [sig_w_over, w_over_script, control_block(LEAF_PQ)]
    vectors.append(_vector(
        "invalid (weight budget): 40 ML-DSA checks exceed witness_size + 50 budget at weight 100",
        tx_w_over,
        w_over_spent,
        result="TAPSCRIPT_VALIDATION_WEIGHT",
    ))

    # 4. OP_INTERNALKEY must fail cleanly in P2MR (no internal key exists)
    ik_script = bytes([OP_INTERNALKEY, OP_DROP]) + push_int(1)
    ik_lh = leaf_hash(LEAF_TAPSCRIPT, ik_script)
    ik_spk = p2mr_script_pubkey(ik_lh)
    ik_spent = [TxOut(AMOUNT, ik_spk)]
    tx_ik = Tx(vin=[TxIn(prev_txid, 0)], vout=[TxOut(AMOUNT - 3_000, PAYEE_SPK)])
    tx_ik.vin[0].witness = [ik_script, control_block(LEAF_TAPSCRIPT)]
    vectors.append(_vector(
        "invalid (P2MR): OP_INTERNALKEY fails script execution because P2MR has no internal key",
        tx_ik,
        ik_spent,
        result="INVALID_STACK_OPERATION",
    ))

    return vectors


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate P2MR + ML-DSA-44 spend test vectors.")
    parser.add_argument("--core-only", action="store_true", help="Write only vectors/p2mr_mldsa_spend.json")
    args = parser.parse_args()

    with oqs.Signature(MLDSA44_ALG) as signer:
        pk = signer.generate_keypair()
        core = build_core_vectors(signer, pk)
        core_doc = {
            "comment": (
                "P2MR (BIP-360 0.13.0) + OP_CHECKSIG_MLDSA spend vectors. Verify input `index` of `tx` "
                "against `prevouts` with P2SH, WITNESS, TAPROOT and P2MR consensus rules; `result` is "
                "OK or the expected script error."
            ),
            "bip360_version": "0.13.0",
            "vectors": core,
        }
        with open("vectors/p2mr_mldsa_spend.json", "w") as f:
            json.dump(core_doc, f, indent=1)
            f.write("\n")
        print(f"wrote {len(core)} vectors to vectors/p2mr_mldsa_spend.json")

        if not args.core_only:
            extended = build_extended_vectors(signer, pk)
            ext_doc = {
                "comment": (
                    "Extended P2MR + ML-DSA-44 spend vectors covering Option B (OP_CHECKSIG_MLDSA_CHUNKED), "
                    "PQ_CSFS (OP_CHECKSIGFROMSTACK with ctx='bitcoin/csfs'), validation weight bounds, "
                    "and OP_INTERNALKEY rejection."
                ),
                "bip360_version": "0.13.0",
                "vectors": extended,
            }
            with open("vectors/p2mr_mldsa_extended.json", "w") as f:
                json.dump(ext_doc, f, indent=1)
                f.write("\n")
            print(f"wrote {len(extended)} vectors to vectors/p2mr_mldsa_extended.json")


if __name__ == "__main__":
    main()
