"""End-to-end P2MR spend against the Inquisition prototype on regtest.

Funds a P2MR output from the node's wallet, spends it through an ML-DSA-44
leaf (leaf version 0xc2, OP_CHECKSIG_MLDSA = 0xc4), and mines the spend.
Also checks that the node refuses a spend whose output changed after signing.

Usage:
  uv run python p2mr_regtest.py <bitcoin-cli> <datadir> <rpcport> [--single-leaf]
"""

import argparse
import json
import subprocess

import oqs

from btc_pq import KEY_VERSION_MLDSA, LEAF_PQ, LEAF_TAPSCRIPT, MLDSA44_ALG, OP_CHECKSIG, OP_CHECKSIG_MLDSA
from btc_pq.p2mr import (
    branch_hash,
    control_block,
    leaf_hash,
    p2mr_script_pubkey,
    push_data,
    segwit_address,
)
from btc_pq.tx import Tx, TxIn, TxOut, bip341_script_sighash


class Node:
    def __init__(self, cli: str, datadir: str, port: int | str):
        self.base = [cli, "-regtest", f"-datadir={datadir}", f"-rpcport={port}"]

    def __call__(self, *args):
        cmd = self.base + [str(a).lower() if isinstance(a, bool) else str(a) for a in args]
        out = subprocess.run(cmd, capture_output=True, text=True)
        if out.returncode:
            raise RuntimeError(out.stderr.strip())
        try:
            return json.loads(out.stdout)
        except json.JSONDecodeError:
            return out.stdout.strip()


def main() -> None:
    parser = argparse.ArgumentParser(description="End-to-end P2MR ML-DSA spend on regtest.")
    parser.add_argument("bitcoin_cli", help="Path to bitcoin-cli binary")
    parser.add_argument("datadir", help="Node datadir path")
    parser.add_argument("rpcport", help="Node RPC port")
    parser.add_argument(
        "--single-leaf",
        action="store_true",
        help="Use a BIP-360 0.13.0 depth-zero single-leaf ML-DSA-44 tree",
    )
    args = parser.parse_args()

    node = Node(args.bitcoin_cli, args.datadir, args.rpcport)
    info = node("getdeploymentinfo")["deployments"].get("p2mr", {})
    print("p2mr deployment active:", info.get("active"))

    signer = oqs.Signature(MLDSA44_ALG)
    pk = signer.generate_keypair()
    pq_leaf = push_data(pk) + bytes([OP_CHECKSIG_MLDSA])
    pq_h = leaf_hash(LEAF_PQ, pq_leaf)

    if args.single_leaf:
        root = pq_h
        merkle_path = []
    else:
        other_leaf = push_data(bytes(32)) + bytes([OP_CHECKSIG])
        other_h = leaf_hash(LEAF_TAPSCRIPT, other_leaf)
        root = branch_hash(pq_h, other_h)
        merkle_path = [other_h]

    spk = p2mr_script_pubkey(root)
    addr = segwit_address("bcrt", 2, root)
    print(f"P2MR address (depth {len(merkle_path)}):", addr)

    # Fund it
    if "w" not in node("listwallets"):
        node("createwallet", "w")
    node("generatetoaddress", 101, node("getnewaddress"))
    fund_txid = node("sendtoaddress", addr, 1.0)
    node("generatetoaddress", 1, node("getnewaddress"))
    fund = node("getrawtransaction", fund_txid, True)
    vout = next(o["n"] for o in fund["vout"] if o["scriptPubKey"]["hex"] == spk.hex())
    amount = round(fund["vout"][vout]["value"] * 1e8)
    print(f"Funded {amount} sat in {fund_txid}:{vout}")

    def build(pay_to_hex: str, fee: int) -> Tx:
        spent = [TxOut(amount, spk)]
        tx = Tx(
            vin=[TxIn(bytes.fromhex(fund_txid)[::-1], vout, sequence=0xFFFFFFFD)],
            vout=[TxOut(amount - fee, bytes.fromhex(pay_to_hex))],
        )
        msg = bip341_script_sighash(tx, 0, spent, pq_h, KEY_VERSION_MLDSA)
        tx.vin[0].witness = [signer.sign(msg), pq_leaf, control_block(LEAF_PQ, merkle_path)]
        return tx

    dest = node("getaddressinfo", node("getnewaddress", "", "bech32m"))["scriptPubKey"]
    fee = 20_000
    tx = build(dest, fee)
    print(f"Spend: {len(tx.ser())} B, vsize {tx.vsize()} vB, fee {fee / tx.vsize():.1f} sat/vB")

    # Tampered copy: change the output amount after signing
    bad = build(dest, fee)
    bad.vout[0].value -= 1
    res = node("testmempoolaccept", json.dumps([bad.ser().hex()]))[0]
    print("Tampered spend accepted:", res["allowed"], "-", res.get("reject-reason"))

    res = node("testmempoolaccept", json.dumps([tx.ser().hex()]))[0]
    print("Valid spend accepted:   ", res["allowed"], res.get("reject-reason", ""))
    txid = node("sendrawtransaction", tx.ser().hex())
    block = node("generatetoaddress", 1, node("getnewaddress"))[0]
    conf = node("getrawtransaction", txid, True, block)
    print(f"Mined {txid} in block {block[:16]}... (witness items: {len(conf['vin'][0]['txinwitness'])})")


if __name__ == "__main__":
    main()
