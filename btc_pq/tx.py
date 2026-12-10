"""BIP-144 segwit transaction serialization, parsing, and full BIP-341/342 sighash."""

from __future__ import annotations

import struct
from collections.abc import Sequence
from dataclasses import dataclass, field

from btc_pq.p2mr import compact_size, dsha256, read_compact_size, sha256, tagged_hash

SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80

VALID_SIGHASH_TYPES = frozenset({
    SIGHASH_DEFAULT,
    SIGHASH_ALL,
    SIGHASH_NONE,
    SIGHASH_SINGLE,
    SIGHASH_ALL | SIGHASH_ANYONECANPAY,
    SIGHASH_NONE | SIGHASH_ANYONECANPAY,
    SIGHASH_SINGLE | SIGHASH_ANYONECANPAY,
})


def ser_script(script: bytes) -> bytes:
    return compact_size(len(script)) + script


@dataclass
class TxIn:
    txid: bytes  # internal byte order (32 bytes)
    vout: int
    sequence: int = 0xFFFFFFFD
    script_sig: bytes = b""
    witness: list[bytes] = field(default_factory=list)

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
    vin: list[TxIn]
    vout: list[TxOut]
    version: int = 2
    locktime: int = 0

    def ser(self, with_witness: bool = True) -> bytes:
        out = struct.pack("<i", self.version)
        wit = with_witness and any(i.witness for i in self.vin)
        if wit:
            out += b"\x00\x01"
        out += compact_size(len(self.vin))
        for i in self.vin:
            out += i.outpoint() + ser_script(i.script_sig) + struct.pack("<I", i.sequence)
        out += compact_size(len(self.vout)) + b"".join(o.ser() for o in self.vout)
        if wit:
            for i in self.vin:
                out += compact_size(len(i.witness)) + b"".join(ser_script(w) for w in i.witness)
        return out + struct.pack("<I", self.locktime)

    @classmethod
    def parse(cls, raw: bytes) -> Tx:
        """Parse a raw legacy or BIP-144 segwit transaction."""
        mv = memoryview(raw)
        if len(mv) < 10:
            raise ValueError("transaction too short")
        version, = struct.unpack_from("<i", mv, 0)
        pos = 4
        has_witness = False
        if mv[pos] == 0x00 and mv[pos + 1] == 0x01:
            has_witness = True
            pos += 2
        n_vin, pos = read_compact_size(mv, pos)
        vin: list[TxIn] = []
        for _ in range(n_vin):
            txid = bytes(mv[pos:pos + 32])
            if len(txid) != 32:
                raise ValueError("truncated txin txid")
            pos += 32
            vout, = struct.unpack_from("<I", mv, pos)
            pos += 4
            ss_len, pos = read_compact_size(mv, pos)
            script_sig = bytes(mv[pos:pos + ss_len])
            if len(script_sig) != ss_len:
                raise ValueError("truncated scriptSig")
            pos += ss_len
            sequence, = struct.unpack_from("<I", mv, pos)
            pos += 4
            vin.append(TxIn(txid=txid, vout=vout, sequence=sequence, script_sig=script_sig))

        n_vout, pos = read_compact_size(mv, pos)
        vout_list: list[TxOut] = []
        for _ in range(n_vout):
            value, = struct.unpack_from("<q", mv, pos)
            pos += 8
            spk_len, pos = read_compact_size(mv, pos)
            spk = bytes(mv[pos:pos + spk_len])
            if len(spk) != spk_len:
                raise ValueError("truncated scriptPubKey")
            pos += spk_len
            vout_list.append(TxOut(value=value, script_pubkey=spk))

        if has_witness:
            for txin in vin:
                n_items, pos = read_compact_size(mv, pos)
                items: list[bytes] = []
                for _ in range(n_items):
                    item_len, pos = read_compact_size(mv, pos)
                    item = bytes(mv[pos:pos + item_len])
                    if len(item) != item_len:
                        raise ValueError("truncated witness item")
                    pos += item_len
                    items.append(item)
                txin.witness = items

        if pos + 4 != len(mv):
            raise ValueError(f"trailing or truncated locktime bytes ({len(mv) - pos} remaining)")
        locktime, = struct.unpack_from("<I", mv, pos)
        return cls(vin=vin, vout=vout_list, version=version, locktime=locktime)

    def txid(self) -> str:
        return dsha256(self.ser(False))[::-1].hex()

    def wtxid(self) -> str:
        return dsha256(self.ser(True))[::-1].hex()

    def weight(self) -> int:
        return len(self.ser(False)) * 3 + len(self.ser(True))

    def vsize(self) -> int:
        return (self.weight() + 3) // 4


def bip341_script_sighash(
    tx: Tx,
    idx: int,
    spent: Sequence[TxOut],
    tapleaf: bytes,
    key_version: int = 0,
    hash_type: int = SIGHASH_DEFAULT,
    *,
    annex: bytes | None = None,
    codesep_pos: int = 0xFFFFFFFF,
) -> bytes:
    """Full BIP-341 / BIP-342 signature message for a script-path spend (`ext_flag = 1`).

    Supports all valid BIP-341 hash types (`DEFAULT`, `ALL`, `NONE`, `SINGLE`,
    and `ANYONECANPAY` combinations), optional annex, and `OP_CODESEPARATOR` position.
    """
    if hash_type not in VALID_SIGHASH_TYPES:
        raise ValueError(f"invalid BIP-341 sighash type: 0x{hash_type:02x}")
    if not (0 <= idx < len(tx.vin)):
        raise ValueError(f"input index {idx} out of range (len={len(tx.vin)})")
    if len(spent) != len(tx.vin):
        raise ValueError(f"spent prevouts count ({len(spent)}) != vin count ({len(tx.vin)})")

    output_type = SIGHASH_ALL if hash_type == SIGHASH_DEFAULT else (hash_type & 0x03)
    input_type = hash_type & SIGHASH_ANYONECANPAY

    if output_type == SIGHASH_SINGLE and idx >= len(tx.vout):
        raise ValueError(f"SIGHASH_SINGLE with input index {idx} >= len(vout) {len(tx.vout)}")

    m = bytearray()
    m.append(hash_type)
    m += struct.pack("<i", tx.version)
    m += struct.pack("<I", tx.locktime)

    if input_type != SIGHASH_ANYONECANPAY:
        m += sha256(b"".join(i.outpoint() for i in tx.vin))
        m += sha256(b"".join(struct.pack("<q", o.value) for o in spent))
        m += sha256(b"".join(ser_script(o.script_pubkey) for o in spent))
        m += sha256(b"".join(struct.pack("<I", i.sequence) for i in tx.vin))

    if output_type not in (SIGHASH_NONE, SIGHASH_SINGLE):
        m += sha256(b"".join(o.ser() for o in tx.vout))

    annex_present = 1 if annex is not None else 0
    m.append(1 * 2 + annex_present)  # ext_flag = 1 (BIP-342 script path)

    if input_type == SIGHASH_ANYONECANPAY:
        txin = tx.vin[idx]
        prevout = spent[idx]
        m += txin.outpoint()
        m += struct.pack("<q", prevout.value)
        m += ser_script(prevout.script_pubkey)
        m += struct.pack("<I", txin.sequence)
    else:
        m += struct.pack("<I", idx)

    if annex is not None:
        m += sha256(ser_script(annex))

    if output_type == SIGHASH_SINGLE:
        m += sha256(tx.vout[idx].ser())

    # BIP-342 script-path extension
    m += tapleaf
    m.append(key_version)
    m += struct.pack("<I", codesep_pos)

    return tagged_hash("TapSighash", b"\x00" + bytes(m))  # epoch 0
