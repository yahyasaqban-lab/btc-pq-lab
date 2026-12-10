"""Unit tests for btc_pq.p2mr and official BIP-360 construction vectors."""

import unittest

from btc_pq import LEAF_PQ, LEAF_TAPSCRIPT, MLDSA44_PK_SIZE, MLDSA44_SIG_SIZE
from btc_pq.p2mr import (
    branch_hash,
    build_tree,
    chunk_bytes,
    compact_size,
    control_block,
    decode_script_num,
    decode_segwit_address,
    encode_script_num,
    leaf_hash,
    mldsa_chunked_script,
    mldsa_chunked_witness,
    p2mr_script_pubkey,
    push_data,
    read_compact_size,
    segwit_address,
    tagged_hash,
    verify_merkle_proof,
)
from check_bip360_vectors import DEFAULT_VECTOR_FILES, check_file


class TestP2MRPrimitives(unittest.TestCase):
    def test_compact_size_roundtrip(self) -> None:
        for val in (0, 1, 252, 253, 520, 1312, 2420, 65535, 65536, 1_000_000):
            raw = compact_size(val)
            decoded, next_pos = read_compact_size(raw, 0)
            self.assertEqual(decoded, val)
            self.assertEqual(next_pos, len(raw))

    def test_script_num_roundtrip_and_non_minimal(self) -> None:
        for val in (-1000, -128, -127, -1, 0, 1, 5, 127, 128, 255, 1000):
            enc = encode_script_num(val)
            self.assertEqual(decode_script_num(enc), val)
        with self.assertRaises(ValueError):
            decode_script_num(b"\x00")  # non-minimal zero
        with self.assertRaises(ValueError):
            decode_script_num(b"\x01\x00")  # trailing zero byte

    def test_bech32m_roundtrip(self) -> None:
        root = tagged_hash("TestRoot", b"p2mr")
        for hrp in ("bc", "tb", "bcrt"):
            addr = segwit_address(hrp, 2, root)
            ver, prog = decode_segwit_address(hrp, addr)
            self.assertEqual(ver, 2)
            self.assertEqual(prog, root)

    def test_control_block_parity_bit(self) -> None:
        ctrl = control_block(LEAF_PQ, [bytes(32)])
        self.assertEqual(ctrl[0], LEAF_PQ | 1)
        self.assertEqual(len(ctrl), 33)
        with self.assertRaises(ValueError):
            control_block(0xC3)  # odd leaf version rejected

    def test_merkle_proof_and_parity_rejection(self) -> None:
        s0 = push_data(b"\x11" * 32)
        s1 = push_data(b"\x22" * 32)
        h0 = leaf_hash(LEAF_TAPSCRIPT, s0)
        h1 = leaf_hash(LEAF_PQ, s1)
        root = branch_hash(h0, h1)

        ctrl = control_block(LEAF_PQ, [h0])
        ok, err, ver = verify_merkle_proof(root, s1, ctrl)
        self.assertTrue(ok)
        self.assertEqual(err, "OK")
        self.assertEqual(ver, LEAF_PQ)

        # Clear parity bit -> P2MR_CONTROL_PARITY
        bad_ctrl = bytes([ctrl[0] & 0xFE]) + ctrl[1:]
        ok, err, _ = verify_merkle_proof(root, s1, bad_ctrl)
        self.assertFalse(ok)
        self.assertEqual(err, "P2MR_CONTROL_PARITY")

        # Wrong sibling -> WITNESS_PROGRAM_MISMATCH
        wrong_sib = ctrl[:1] + bytes(32)
        ok, err, _ = verify_merkle_proof(root, s1, wrong_sib)
        self.assertFalse(ok)
        self.assertEqual(err, "WITNESS_PROGRAM_MISMATCH")

    def test_build_tree_depth_two(self) -> None:
        tree = [
            [
                {"id": 0, "leafVersion": LEAF_PQ, "script": "51"},
                {"id": 1, "leafVersion": LEAF_TAPSCRIPT, "script": "52"},
            ],
            {"id": 2, "leafVersion": LEAF_TAPSCRIPT, "script": "53"},
        ]
        root, leaves = build_tree(tree)
        self.assertEqual(len(p2mr_script_pubkey(root)), 34)
        self.assertEqual(len(leaves), 3)
        for leaf_id, ver, path in leaves:
            script = bytes.fromhex(["51", "52", "53"][leaf_id])
            ok, err, got_ver = verify_merkle_proof(root, script, control_block(ver, path))
            self.assertTrue(ok, err)
            self.assertEqual(got_ver, ver)

    def test_option_b_chunking(self) -> None:
        pk = bytes(range(256)) * 5 + bytes(32)
        self.assertEqual(len(pk), MLDSA44_PK_SIZE)
        pk_chunks = chunk_bytes(pk)
        self.assertEqual([len(c) for c in pk_chunks], [520, 520, 272])
        script = mldsa_chunked_script(pk)
        self.assertEqual(len(script), 1323)  # matches docs/size-limit-alternatives.md

        sig = b"\xab" * MLDSA44_SIG_SIZE
        wit = mldsa_chunked_witness(sig)
        self.assertEqual([len(c) for c in wit[:-1]], [520, 520, 520, 520, 340])
        self.assertEqual(decode_script_num(wit[-1]), 5)

    def test_official_bip360_construction_vectors(self) -> None:
        total_passed = total_checked = 0
        for path in DEFAULT_VECTOR_FILES:
            passed, total = check_file(path)
            self.assertEqual(passed, total, f"mismatch in {path}")
            total_passed += passed
            total_checked += total
        self.assertEqual(total_checked, 13)
        self.assertEqual(total_passed, 13)


if __name__ == "__main__":
    unittest.main()
