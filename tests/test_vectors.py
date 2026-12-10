"""Consensus verifier tests for P2MR + ML-DSA-44 spend vectors (BIP-360 0.13.0 and 0.12.0 delta)."""

import json
import unittest

from btc_pq.interpreter import verify_p2mr_spend
from btc_pq.tx import Tx, TxOut
from verify_mldsa_vectors import verify_vector_file


class TestSpendVectors(unittest.TestCase):
    def test_core_mldsa_spend_vectors_bip360_013(self) -> None:
        passed, total = verify_vector_file("vectors/p2mr_mldsa_spend.json", bip360_version="0.13")
        self.assertGreaterEqual(total, 19)
        self.assertEqual(passed, total)

    def test_extended_vectors_option_b_and_pq_csfs(self) -> None:
        passed, total = verify_vector_file("vectors/p2mr_mldsa_extended.json", bip360_version="0.13")
        self.assertGreaterEqual(total, 10)
        self.assertEqual(passed, total)

    def test_bip360_012_vs_013_depth_zero_delta(self) -> None:
        """Putting back BIP-360 0.12.0's depth-zero auto-success makes the depth-zero OP_RETURN vector pass."""
        with open("vectors/p2mr_mldsa_spend.json") as f:
            vectors = json.load(f)["vectors"]
        depth0_op_return = next(v for v in vectors if v["result"] == "OP_RETURN")
        tx = Tx.parse(bytes.fromhex(depth0_op_return["tx"]))
        prevouts = [TxOut(p["amount"], bytes.fromhex(p["scriptPubKey"])) for p in depth0_op_return["prevouts"]]

        self.assertEqual(verify_p2mr_spend(tx, depth0_op_return["index"], prevouts, bip360_version="0.13"), "OP_RETURN")
        self.assertEqual(verify_p2mr_spend(tx, depth0_op_return["index"], prevouts, bip360_version="0.12"), "OK")


if __name__ == "__main__":
    unittest.main()
