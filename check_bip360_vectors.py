"""Check this lab's P2MR hashing and address code against the official BIP-360 test vectors.

Vectors: bitcoin/bips, bip-0360/ref-impl/common/tests/data/ (copied into vectors/).
"""

import json
import sys

from p2mr_toy import branch_hash, compact_size, segwit_address, tagged_hash


def leaf_hash(version: int, script: bytes) -> bytes:
    return tagged_hash("TapLeaf", bytes([version]) + compact_size(len(script)) + script)


def build(node):
    """Return (merkle_root, [(leaf_id, control_block)]) for a BIP-341-style nested-list tree."""
    if isinstance(node, dict):
        h = leaf_hash(node["leafVersion"], bytes.fromhex(node["script"]))
        return h, [(node["id"], node["leafVersion"], [])]
    left, right = node
    lh, lleaves = build(left)
    rh, rleaves = build(right)
    leaves = [(i, v, p + [rh]) for i, v, p in lleaves] + [(i, v, p + [lh]) for i, v, p in rleaves]
    return branch_hash(lh, rh), leaves


def main() -> None:
    failed = checked = 0
    for path in sys.argv[1:] or ["vectors/p2mr_construction.json", "vectors/p2mr_pqc_construction.json"]:
        for v in json.load(open(path))["test_vectors"]:
            exp, tree = v["expected"], v["given"].get("scriptTree")
            if "error" in exp or not tree:
                continue
            root, leaves = build(tree)
            spk = (bytes([0x52, 32]) + root).hex()
            addr = segwit_address("bc", 2, root)
            controls = [(bytes([ver | 1]) + b"".join(p)).hex() for _, ver, p in sorted(leaves)]
            ok = (spk == exp["scriptPubKey"] and addr == exp["bip350Address"]
                  and controls == exp["scriptPathControlBlocks"])
            checked += 1
            failed += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {path.split('/')[-1]:<28} {v['id']}")
    print(f"\n{checked - failed}/{checked} vectors match")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
