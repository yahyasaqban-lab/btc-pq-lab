"""Toy BIP-360 spend as a real, serialized segwit transaction.

Builds on p2mr_toy.py, but now:
- the sighash follows BIP-341 for a script-path spend (SIGHASH_DEFAULT,
  ext_flag = 1, tapleaf hash, key_version 0, no OP_CODESEPARATOR);
- the transaction is serialized byte-for-byte as BIP-144 segwit, so txid,
  wtxid, weight and vsize are measured, not modelled.

Still a teaching model: the post-quantum opcodes are placeholders and no
node will accept this transaction.
"""

import hashlib
import struct
from dataclasses import dataclass, field

from p2mr_toy import (branch_hash, compact_size, leaf_hash, make_leaf,
                      segwit_address, tagged_hash, verify, LEAF_VERSION,
                      OP_CHECKSIG_MLDSA, OP_CHECKSIG_SLHDSA)

SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def dsha256(b: bytes) -> bytes:
    return sha256(sha256(b))


def ser_script(s: bytes) -> bytes:
    return compact_size(len(s)) + s


@dataclass
class TxIn:
    txid: bytes          # internal byte order
    vout: int
    sequence: int = 0xFFFFFFFD
    witness: list = field(default_factory=list)

    def outpoint(self) -> bytes:
        return self.txid + struct.pack("<I", self.vout)


@dataclass
class TxOut:
    value: int
    script_pubkey: bytes

    def ser(self) -> bytes:
        return struct.pack("<q", self.value) + ser_script(self.script_pubkey)


@dataclass
class Tx:
    vin: list
    vout: list
    version: int = 2
    locktime: int = 0

    def ser(self, with_witness: bool = True) -> bytes:
        out = struct.pack("<i", self.version)
        wit = with_witness and any(i.witness for i in self.vin)
        if wit:
            out += b"\x00\x01"
        out += compact_size(len(self.vin))
        for i in self.vin:
            out += i.outpoint() + b"\x00" + struct.pack("<I", i.sequence)  # empty scriptSig
        out += compact_size(len(self.vout)) + b"".join(o.ser() for o in self.vout)
        if wit:
            for i in self.vin:
                out += compact_size(len(i.witness)) + b"".join(ser_script(w) for w in i.witness)
        return out + struct.pack("<I", self.locktime)

    def txid(self) -> str:
        return dsha256(self.ser(False))[::-1].hex()

    def wtxid(self) -> str:
        return dsha256(self.ser(True))[::-1].hex()

    def weight(self) -> int:
        return len(self.ser(False)) * 3 + len(self.ser(True))

    def vsize(self) -> int:
        return (self.weight() + 3) // 4


def bip341_script_sighash(tx: Tx, idx: int, spent: list, tapleaf: bytes, key_version: int = 0,
                          hash_type: int = SIGHASH_DEFAULT) -> bytes:
    """BIP-341/342 signature message, script path (ext_flag = 1).

    Only SIGHASH_DEFAULT and SIGHASH_ALL, which commit to the same data."""
    assert hash_type in (SIGHASH_DEFAULT, SIGHASH_ALL)
    m = bytes([hash_type])
    m += struct.pack("<i", tx.version) + struct.pack("<I", tx.locktime)
    m += sha256(b"".join(i.outpoint() for i in tx.vin))
    m += sha256(b"".join(struct.pack("<q", o.value) for o in spent))
    m += sha256(b"".join(ser_script(o.script_pubkey) for o in spent))
    m += sha256(b"".join(struct.pack("<I", i.sequence) for i in tx.vin))
    m += sha256(b"".join(o.ser() for o in tx.vout))
    m += bytes([1 * 2 + 0])                       # spend_type: ext_flag 1, no annex
    m += struct.pack("<I", idx)
    m += tapleaf + bytes([key_version]) + struct.pack("<I", 0xFFFFFFFF)  # key_version, codesep_pos
    return tagged_hash("TapSighash", b"\x00" + m)  # epoch 0


def main() -> None:
    leaves = [make_leaf("ML-DSA-44", OP_CHECKSIG_MLDSA),
              make_leaf("SLH_DSA_PURE_SHA2_128S", OP_CHECKSIG_SLHDSA)]
    root = branch_hash(leaf_hash(leaves[0]["script"]), leaf_hash(leaves[1]["script"]))
    spk = bytes([0x52, 32]) + root
    print("P2MR address (signet):", segwit_address("tb", 2, root))

    # The coin being spent: 100,000 sat sitting in the P2MR output
    funding = TxOut(100_000, spk)
    prev_txid = sha256(b"toy funding transaction")

    for use, leaf in enumerate(leaves):
        tx = Tx(vin=[TxIn(prev_txid, 0)],
                vout=[TxOut(60_000, bytes([0x51, 32]) + sha256(b"recipient")),   # P2TR payee
                      TxOut(30_000, spk)])                                       # change back to P2MR
        tapleaf = leaf_hash(leaf["script"])
        msg = bip341_script_sighash(tx, 0, [funding], tapleaf)
        sig = leaf["signer"].sign(msg)
        sibling = leaf_hash(leaves[1 - use]["script"])
        tx.vin[0].witness = [sig, leaf["script"], bytes([LEAF_VERSION]) + sibling]

        # Node-side check, now over the real BIP-341 message
        ok = verify_tx(spk, tx, [funding])
        fee = funding.value - sum(o.value for o in tx.vout)
        print(f"\nSpend via {leaf['alg']}")
        print(f"  txid   {tx.txid()}")
        print(f"  size   {len(tx.ser())} B, weight {tx.weight()} WU, vsize {tx.vsize()} vB")
        print(f"  fee    {fee} sat = {fee / tx.vsize():.1f} sat/vB")
        print(f"  valid  {ok}")
        if use == 0:
            hexed = tx.ser().hex()
            print(f"  raw    {hexed[:96]}... ({len(hexed) // 2} bytes)")

    # Changing any output after signing must break the signature
    tx.vout[0].value -= 1
    print("\nOutput amount changed after signing -> valid:", verify_tx(spk, tx, [funding]))


def verify_tx(spk: bytes, tx: Tx, spent: list) -> bool:
    sig, script, control = tx.vin[0].witness
    msg = bip341_script_sighash(tx, 0, spent, leaf_hash(script))
    # reuse p2mr_toy.verify's Merkle + signature check by handing it the message hook
    return verify(spk, [sig, script, control], msg, sighash_fn=lambda *_: msg)


if __name__ == "__main__":
    main()
