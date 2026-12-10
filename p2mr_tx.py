"""BIP-360 (0.13.0) P2MR spend as a real, serialized segwit transaction.

Builds on btc_pq and measures real serialized sizes, weights, and vbytes for:
- Single-leaf ML-DSA-44 (depth 0, BIP-360 0.13.0, Option A leaf 0xc2)
- 2-leaf ML-DSA-44 + SLH-DSA-128s backup tree (depth 1, Option A leaf 0xc2)
- Single-leaf Option B chunked ML-DSA-44 (OP_CHECKSIG_MLDSA_CHUNKED, leaf 0xc0)

Uses the full BIP-341/342 script-path sighash with key_version = 2 for ML-DSA-44
and verifies ML-DSA spends with btc_pq.interpreter.verify_p2mr_spend.
"""

import oqs

from btc_pq import KEY_VERSION_MLDSA, LEAF_PQ, LEAF_TAPSCRIPT, MLDSA44_ALG, OP_CHECKSIG_MLDSA
from btc_pq.interpreter import verify_p2mr_spend
from btc_pq.p2mr import (
    branch_hash,
    control_block,
    leaf_hash,
    mldsa_chunked_script,
    mldsa_chunked_witness,
    p2mr_script_pubkey,
    push_data,
    segwit_address,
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
    dsha256,
    ser_script,
)
from p2mr_toy import OP_CHECKSIG_SLHDSA, make_leaf, verify

__all__ = [
    "SIGHASH_ALL",
    "SIGHASH_ANYONECANPAY",
    "SIGHASH_DEFAULT",
    "SIGHASH_NONE",
    "SIGHASH_SINGLE",
    "Tx",
    "TxIn",
    "TxOut",
    "bip341_script_sighash",
    "dsha256",
    "ser_script",
    "sha256",
    "verify_tx",
]


def verify_tx(spk: bytes, tx: Tx, spent: list[TxOut]) -> bool:
    """Verify a P2MR spend (via consensus interpreter for ML-DSA, toy verify for SLH-DSA)."""
    sig, script, control = tx.vin[0].witness[0], tx.vin[0].witness[-2], tx.vin[0].witness[-1]
    if script and script[-1] == OP_CHECKSIG_SLHDSA:
        lh = leaf_hash(control[0] & 0xFE, script)
        msg = bip341_script_sighash(tx, 0, spent, lh, key_version=KEY_VERSION_MLDSA)
        return verify(spk, [sig, script, control], msg, sighash_fn=lambda *_: msg)
    return verify_p2mr_spend(tx, 0, spent) == "OK"


def main() -> None:
    leaves = [
        make_leaf(MLDSA44_ALG, OP_CHECKSIG_MLDSA),
        make_leaf("SLH_DSA_PURE_SHA2_128S", OP_CHECKSIG_SLHDSA),
    ]
    lh0 = leaf_hash(LEAF_PQ, leaves[0]["script"])
    lh1 = leaf_hash(LEAF_PQ, leaves[1]["script"])
    root = branch_hash(lh0, lh1)
    spk = p2mr_script_pubkey(root)
    print("P2MR 2-leaf address (signet):", segwit_address("tb", 2, root))

    funding = TxOut(100_000, spk)
    prev_txid = sha256(b"toy funding transaction")
    payee_spk = bytes([0x51, 32]) + sha256(b"recipient")

    for use, leaf in enumerate(leaves):
        tx = Tx(
            vin=[TxIn(prev_txid, 0)],
            vout=[TxOut(60_000, payee_spk), TxOut(30_000, spk)],
        )
        tapleaf = lh0 if use == 0 else lh1
        sibling = lh1 if use == 0 else lh0
        msg = bip341_script_sighash(tx, 0, [funding], tapleaf, key_version=KEY_VERSION_MLDSA)
        sig = leaf["signer"].sign(msg)
        tx.vin[0].witness = [sig, leaf["script"], control_block(LEAF_PQ, [sibling])]

        ok = verify_tx(spk, tx, [funding])
        fee = funding.value - sum(o.value for o in tx.vout)
        print(f"\n2-leaf spend via {leaf['alg']} (leaf 0xc2)")
        print(f"  txid   {tx.txid()}")
        print(f"  size   {len(tx.ser())} B, weight {tx.weight()} WU, vsize {tx.vsize()} vB")
        print(f"  fee    {fee} sat = {fee / tx.vsize():.1f} sat/vB")
        print(f"  valid  {ok}")
        if use == 0:
            hexed = tx.ser().hex()
            print(f"  raw    {hexed[:96]}... ({len(hexed) // 2} bytes)")

    # Single-leaf (depth 0, BIP-360 0.13.0): Option A (leaf 0xc2) vs Option B (leaf 0xc0 chunked)
    with oqs.Signature(MLDSA44_ALG) as signer:
        pk = signer.generate_keypair()
        opt_a_script = push_data(pk) + bytes([OP_CHECKSIG_MLDSA])
        opt_a_lh = leaf_hash(LEAF_PQ, opt_a_script)
        opt_a_spk = p2mr_script_pubkey(opt_a_lh)
        opt_a_fund = TxOut(100_000, opt_a_spk)
        tx_a = Tx(vin=[TxIn(prev_txid, 0)], vout=[TxOut(90_000, payee_spk)])
        sig_a = signer.sign(bip341_script_sighash(tx_a, 0, [opt_a_fund], opt_a_lh, KEY_VERSION_MLDSA))
        tx_a.vin[0].witness = [sig_a, opt_a_script, control_block(LEAF_PQ)]

        opt_b_script = mldsa_chunked_script(pk)
        opt_b_lh = leaf_hash(LEAF_TAPSCRIPT, opt_b_script)
        opt_b_spk = p2mr_script_pubkey(opt_b_lh)
        opt_b_fund = TxOut(100_000, opt_b_spk)
        tx_b = Tx(vin=[TxIn(prev_txid, 0)], vout=[TxOut(90_000, payee_spk)])
        sig_b = signer.sign(bip341_script_sighash(tx_b, 0, [opt_b_fund], opt_b_lh, KEY_VERSION_MLDSA))
        tx_b.vin[0].witness = [*mldsa_chunked_witness(sig_b), opt_b_script, control_block(LEAF_TAPSCRIPT)]

    print(f"\n1-in/1-out depth-0 Option A (leaf 0xc2):        "
          f"vsize {tx_a.vsize()} vB, weight {tx_a.weight()} WU -> {verify_p2mr_spend(tx_a, 0, [opt_a_fund])}")
    print(f"1-in/1-out depth-0 Option B (leaf 0xc0 chunked):"
          f" vsize {tx_b.vsize()} vB, weight {tx_b.weight()} WU -> {verify_p2mr_spend(tx_b, 0, [opt_b_fund])}"
          f" (+{tx_b.vsize() - tx_a.vsize()} vB)")

    # Changing any output after signing must break the signature
    tx_a.vout[0].value -= 1
    print("\nOutput amount changed after signing ->", verify_p2mr_spend(tx_a, 0, [opt_a_fund]))


if __name__ == "__main__":
    main()
