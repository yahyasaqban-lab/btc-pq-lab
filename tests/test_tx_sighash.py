"""Unit tests for segwit transaction serialization/parsing and BIP-341 sighash."""

import unittest

from btc_pq import KEY_VERSION_MLDSA, KEY_VERSION_SCHNORR, LEAF_PQ
from btc_pq.p2mr import leaf_hash, p2mr_script_pubkey, sha256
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


class TestTxAndSighash(unittest.TestCase):
    def _sample_tx(self) -> tuple[Tx, list[TxOut], bytes]:
        spk0 = p2mr_script_pubkey(sha256(b"root0"))
        spk1 = p2mr_script_pubkey(sha256(b"root1"))
        tx = Tx(
            vin=[
                TxIn(sha256(b"prev0"), 0, witness=[b"\x01" * 64, b"\x51", b"\xc3"]),
                TxIn(sha256(b"prev1"), 1, witness=[b"\x02" * 32]),
            ],
            vout=[
                TxOut(40_000, bytes([0x51, 32]) + sha256(b"out0")),
                TxOut(50_000, bytes([0x51, 32]) + sha256(b"out1")),
            ],
        )
        spent = [TxOut(60_000, spk0), TxOut(40_000, spk1)]
        tapleaf = leaf_hash(LEAF_PQ, b"\x51")
        return tx, spent, tapleaf

    def test_segwit_parse_roundtrip(self) -> None:
        tx, _, _ = self._sample_tx()
        raw = tx.ser(with_witness=True)
        parsed = Tx.parse(raw)
        self.assertEqual(parsed.ser(True), raw)
        self.assertEqual(parsed.txid(), tx.txid())
        self.assertEqual(parsed.wtxid(), tx.wtxid())
        self.assertEqual(parsed.weight(), tx.weight())
        self.assertEqual(parsed.vsize(), tx.vsize())

    def test_legacy_parse_roundtrip(self) -> None:
        tx = Tx(vin=[TxIn(sha256(b"a"), 2)], vout=[TxOut(12345, b"\x6a\x04test")])
        raw = tx.ser(with_witness=False)
        parsed = Tx.parse(raw)
        self.assertEqual(parsed.ser(False), raw)
        self.assertEqual(parsed.txid(), parsed.wtxid())

    def test_sighash_domain_separation(self) -> None:
        tx, spent, tapleaf = self._sample_tx()
        h_default = bip341_script_sighash(tx, 0, spent, tapleaf, KEY_VERSION_MLDSA, SIGHASH_DEFAULT)
        h_all = bip341_script_sighash(tx, 0, spent, tapleaf, KEY_VERSION_MLDSA, SIGHASH_ALL)
        h_schnorr = bip341_script_sighash(tx, 0, spent, tapleaf, KEY_VERSION_SCHNORR, SIGHASH_DEFAULT)
        self.assertNotEqual(h_default, h_all)
        self.assertNotEqual(h_default, h_schnorr)

    def test_sighash_none_ignores_outputs(self) -> None:
        tx, spent, tapleaf = self._sample_tx()
        h1 = bip341_script_sighash(tx, 0, spent, tapleaf, KEY_VERSION_MLDSA, SIGHASH_NONE)
        tx.vout[0].value -= 123
        tx.vout.pop()
        h2 = bip341_script_sighash(tx, 0, spent, tapleaf, KEY_VERSION_MLDSA, SIGHASH_NONE)
        self.assertEqual(h1, h2)

    def test_sighash_single_commits_only_matching_output(self) -> None:
        tx, spent, tapleaf = self._sample_tx()
        h1 = bip341_script_sighash(tx, 0, spent, tapleaf, KEY_VERSION_MLDSA, SIGHASH_SINGLE)
        tx.vout[1].value -= 999
        h2 = bip341_script_sighash(tx, 0, spent, tapleaf, KEY_VERSION_MLDSA, SIGHASH_SINGLE)
        self.assertEqual(h1, h2)
        tx.vout[0].value -= 1
        h3 = bip341_script_sighash(tx, 0, spent, tapleaf, KEY_VERSION_MLDSA, SIGHASH_SINGLE)
        self.assertNotEqual(h1, h3)

    def test_sighash_single_out_of_bounds_raises(self) -> None:
        tx, spent, tapleaf = self._sample_tx()
        tx.vout = [tx.vout[0]]  # only 1 output, signing input index 1
        with self.assertRaises(ValueError):
            bip341_script_sighash(tx, 1, spent, tapleaf, KEY_VERSION_MLDSA, SIGHASH_SINGLE)

    def test_sighash_anyonecanpay_ignores_other_inputs(self) -> None:
        tx, spent, tapleaf = self._sample_tx()
        ht = SIGHASH_ALL | SIGHASH_ANYONECANPAY
        h1 = bip341_script_sighash(tx, 0, spent, tapleaf, KEY_VERSION_MLDSA, ht)
        tx.vin[1].sequence = 0
        spent[1] = TxOut(999_999, spent[1].script_pubkey)
        h2 = bip341_script_sighash(tx, 0, spent, tapleaf, KEY_VERSION_MLDSA, ht)
        self.assertEqual(h1, h2)

    def test_annex_changes_sighash(self) -> None:
        tx, spent, tapleaf = self._sample_tx()
        h_no_annex = bip341_script_sighash(tx, 0, spent, tapleaf, KEY_VERSION_MLDSA)
        h_annex = bip341_script_sighash(tx, 0, spent, tapleaf, KEY_VERSION_MLDSA, annex=b"\x50\x01\x02")
        self.assertNotEqual(h_no_annex, h_annex)


if __name__ == "__main__":
    unittest.main()
