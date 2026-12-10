"""Check this lab's P2MR hashing and address code against the official BIP-360 test vectors.

Vectors: bitcoin/bips, bip-0360/ref-impl/common/tests/data/ (copied into vectors/).
"""

import json
import sys
from pathlib import Path

from btc_pq.p2mr import build_tree, control_block, p2mr_script_pubkey, segwit_address

DEFAULT_VECTOR_FILES = [
    "vectors/p2mr_construction.json",
    "vectors/p2mr_pqc_construction.json",
]


def check_file(path: str | Path) -> tuple[int, int]:
    """Check all construction vectors in `path`, returning `(passed, total)`."""
    passed = total = 0
    with open(path) as f:
        data = json.load(f)
    for v in data["test_vectors"]:
        exp, tree = v["expected"], v["given"].get("scriptTree")
        if "error" in exp or not tree:
            continue
        root, leaves = build_tree(tree)
        spk = p2mr_script_pubkey(root).hex()
        addr = segwit_address("bc", 2, root)
        controls = [control_block(ver, p).hex() for _, ver, p in sorted(leaves)]
        ok = (
            spk == exp["scriptPubKey"]
            and addr == exp["bip350Address"]
            and controls == exp["scriptPathControlBlocks"]
        )
        total += 1
        passed += int(ok)
        print(f"{'ok  ' if ok else 'FAIL'} {Path(path).name:<28} {v['id']}")
    return passed, total


def main() -> None:
    paths = sys.argv[1:] or DEFAULT_VECTOR_FILES
    passed = total = 0
    for path in paths:
        p, t = check_file(path)
        passed += p
        total += t
    print(f"\n{passed}/{total} vectors match")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
