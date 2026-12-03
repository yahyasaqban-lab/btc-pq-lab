"""End-to-end P2MR spend against the Inquisition prototype on regtest.

Funds a P2MR output from the node's wallet, spends it through an ML-DSA-44
leaf (leaf version 0xc2, OP_CHECKSIG_MLDSA = 0xc4), and mines the spend.
Also checks that the node refuses a spend whose output changed after signing.

Usage: uv run python p2mr_regtest.py <bitcoin-cli> <datadir> <rpcport>
"""

import json
import subprocess
import sys

import oqs

from p2mr_toy import branch_hash, compact_size, push, segwit_address, tagged_hash
from p2mr_tx import Tx, TxIn, TxOut, bip341_script_sighash

LEAF_PQ = 0xC2            # control byte 0xc3: BIP 360 sets the low bit
KEY_VERSION_MLDSA = 2     # BIP 342 key_version for OP_CHECKSIG_MLDSA
LEAF_TAPSCRIPT = 0xC0
OP_CHECKSIG = 0xAC
OP_CHECKSIG_MLDSA = 0xC4


def leaf_hash(version: int, script: bytes) -> bytes:
    return tagged_hash("TapLeaf", bytes([version]) + compact_size(len(script)) + script)


class Node:
    def __init__(self, cli, datadir, port):
        self.base = [cli, "-regtest", f"-datadir={datadir}", f"-rpcport={port}"]

    def __call__(self, *args):
        out = subprocess.run(self.base + [str(a).lower() if isinstance(a, bool) else str(a) for a in args], capture_output=True, text=True)
        if out.returncode:
            raise RuntimeError(out.stderr.strip())
        try:
            return json.loads(out.stdout)
        except json.JSONDecodeError:
            return out.stdout.strip()


def main() -> None:
    node = Node(*sys.argv[1:4])
    info = node("getdeploymentinfo")["deployments"].get("p2mr", {})
    print("p2mr deployment active:", info.get("active"))

    # Tree: ML-DSA-44 leaf (0xc2) + a placeholder tapscript leaf (0xc0)
    signer = oqs.Signature("ML-DSA-44")
    pk = signer.generate_keypair()
    pq_leaf = push(pk) + bytes([OP_CHECKSIG_MLDSA])
    other_leaf = push(bytes(32)) + bytes([OP_CHECKSIG])
    pq_h, other_h = leaf_hash(LEAF_PQ, pq_leaf), leaf_hash(LEAF_TAPSCRIPT, other_leaf)
    root = branch_hash(pq_h, other_h)
    spk = bytes([0x52, 32]) + root
    addr = segwit_address("bcrt", 2, root)
    print("P2MR address:", addr)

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
        tx = Tx(vin=[TxIn(bytes.fromhex(fund_txid)[::-1], vout, sequence=0xFFFFFFFD)],
                vout=[TxOut(amount - fee, bytes.fromhex(pay_to_hex))])
        msg = bip341_script_sighash(tx, 0, spent, pq_h, KEY_VERSION_MLDSA)
        tx.vin[0].witness = [signer.sign(msg), pq_leaf, bytes([LEAF_PQ | 1]) + other_h]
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
