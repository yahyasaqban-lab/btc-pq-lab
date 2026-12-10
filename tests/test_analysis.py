"""Tests for exposed_utxos.py snapshot scanning and migration.py pipeline."""

import json
import struct
import tempfile
import unittest
from pathlib import Path

from btc_pq.p2mr import compact_size
from exposed_utxos import SNAPSHOT_MAGIC, classify, decompress_amount, scan
from migration import compute_model, load_snapshot


def _encode_varint(n: int) -> bytes:
    """Inverse of Bitcoin Core's serialize.h VARINT."""
    buf = bytearray()
    first = True
    while True:
        buf.append((n & 0x7F) | (0x00 if first else 0x80))
        if n <= 0x7F:
            break
        n = (n >> 7) - 1
        first = False
    buf.reverse()
    return bytes(buf)


def _compress_amount(n: int) -> int:
    """Bitcoin Core CompressAmount inverse of decompress_amount."""
    if n == 0:
        return 0
    e = 0
    while (n % 10) == 0 and e < 9:
        n //= 10
        e += 1
    if e < 9:
        d = n % 10
        n //= 10
        return 1 + (n * 9 + d - 1) * 10 + e
    return 1 + (n - 1) * 10 + 9


def _write_synthetic_snapshot(path: Path) -> None:
    """Write a minimal valid Bitcoin Core v2 dumptxoutset snapshot with 5 UTXOs."""
    records = [
        # (txid_byte, vout, height, is_coinbase, sats, compressed_script_bytes)
        # 1. Early 2009 uncompressed P2PK coinbase (50 BTC)
        (1, 0, 1_000, True, 5_000_000_000, _encode_varint(4) + b"\xaa" * 32),
        # 2. Compressed P2PK (1 BTC) in 2012
        (2, 0, 200_000, False, 100_000_000, _encode_varint(2) + b"\xbb" * 32),
        # 3. P2TR dust (546 sat) post-840k
        (3, 0, 900_000, False, 546, _encode_varint(6 + 34) + bytes([0x51, 32]) + b"\xcc" * 32),
        # 4. P2TR large (2 BTC) post-840k
        (4, 0, 910_000, False, 200_000_000, _encode_varint(6 + 34) + bytes([0x51, 32]) + b"\xdd" * 32),
        # 5. P2WPKH hidden (5 BTC) in 2020
        (5, 0, 620_000, False, 500_000_000, _encode_varint(6 + 22) + bytes([0x00, 20]) + b"\xee" * 20),
    ]
    with open(path, "wb") as f:
        f.write(SNAPSHOT_MAGIC)
        f.write(struct.pack("<H", 2))       # version 2
        f.write(b"\xf9\xbe\xb4\xd9")        # mainnet magic
        f.write(b"\x11" * 32)               # base block hash
        f.write(struct.pack("<Q", len(records)))
        for tx_b, vout, height, cb, sats, cscript in records:
            f.write(bytes([tx_b]) * 32)
            f.write(compact_size(1))        # 1 coin per tx
            f.write(compact_size(vout))
            f.write(_encode_varint((height << 1) | int(cb)))
            f.write(_encode_varint(_compress_amount(sats)))
            f.write(cscript)


class TestUtxoAndMigration(unittest.TestCase):
    def test_amount_compression_roundtrip(self) -> None:
        for amt in (0, 1, 546, 1_000, 10_000, 123_456, 100_000_000, 5_000_000_000, 2_100_000_000_000_000):
            self.assertEqual(decompress_amount(_compress_amount(amt)), amt)

    def test_script_classification(self) -> None:
        self.assertEqual(classify(bytes([0x00, 20]) + b"\x00" * 20), "P2WPKH")
        self.assertEqual(classify(bytes([0x00, 32]) + b"\x00" * 32), "P2WSH")
        self.assertEqual(classify(bytes([0x51, 32]) + b"\x00" * 32), "P2TR")
        self.assertEqual(classify(b"\x51\x02\x4e\x73"), "P2A (anchor)")
        self.assertEqual(classify(bytes([0x52, 32]) + b"\x00" * 32), "other witness version")
        self.assertEqual(classify(b"\x6a\x02hi"), "OP_RETURN")

    def test_scan_to_migration_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap_path = Path(tmp) / "utxo.dat"
            json_path = Path(tmp) / "exposed.json"
            _write_synthetic_snapshot(snap_path)

            data = scan(str(snap_path))
            self.assertEqual(data["total_utxos"], 5)
            self.assertEqual(data["by_type"]["P2PK"]["utxos"], 2)
            self.assertEqual(data["by_type"]["P2TR"]["utxos"], 2)
            self.assertEqual(data["by_type"]["P2WPKH"]["utxos"], 1)
            self.assertEqual(data["exposed_coinbase"]["utxos"], 1)
            self.assertEqual(data["exposed_coinbase"]["sats"], 5_000_000_000)
            self.assertEqual(data["p2pk_subtypes"]["uncompressed"]["utxos"], 1)
            self.assertEqual(data["p2pk_subtypes"]["compressed"]["utxos"], 1)
            # Early 2009-2010 era bucket (index 0) should contain the 50 BTC P2PK coinbase
            self.assertEqual(data["exposed_by_era"]["P2PK"][0], [1, 5_000_000_000])

            json_path.write_text(json.dumps(data))
            counts, exposed_buckets = load_snapshot(str(json_path))
            model = compute_model(counts, exposed_buckets, fee_rate=10)
            batched = model["strategies"]["5 coins per tx (batched)"]
            all_exposed_row = next(r for r in batched if r["scenario"].startswith("all exposed"))
            self.assertEqual(all_exposed_row["utxos"], 4)
            # At 10 sat/vB, the 546 sat P2TR dust is excluded from >=1,000 sat cutoff
            s10 = model["fee_sensitivity_5x_batched"][0]
            self.assertEqual(s10["economical_utxos"], 3)


if __name__ == "__main__":
    unittest.main()
