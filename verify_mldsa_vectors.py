"""Offline reference verifier for P2MR + ML-DSA-44 spend test vectors.

Verifies every vector in vectors/p2mr_mldsa_spend.json (and optionally
vectors/p2mr_mldsa_extended.json) using btc_pq.interpreter.verify_p2mr_spend,
checking both valid spends and exact ScriptError names on invalid spends.

Usage:
  uv run python verify_mldsa_vectors.py
  uv run python verify_mldsa_vectors.py vectors/p2mr_mldsa_spend.json --bip360 0.12
"""

import argparse
import json
import sys
from pathlib import Path

from btc_pq.interpreter import verify_p2mr_spend
from btc_pq.tx import Tx, TxOut

DEFAULT_FILES = [
    "vectors/p2mr_mldsa_spend.json",
    "vectors/p2mr_mldsa_extended.json",
]


def verify_vector_file(path: str | Path, *, bip360_version: str = "0.13") -> tuple[int, int]:
    """Verify all vectors in `path`, returning `(passed, total)`."""
    with open(path) as f:
        doc = json.load(f)
    passed = total = 0
    for idx, v in enumerate(doc["vectors"], start=1):
        tx = Tx.parse(bytes.fromhex(v["tx"]))
        prevouts = [TxOut(p["amount"], bytes.fromhex(p["scriptPubKey"])) for p in v["prevouts"]]
        got = verify_p2mr_spend(tx, v["index"], prevouts, bip360_version=bip360_version)
        expected = v["result"]
        ok = got == expected
        total += 1
        passed += int(ok)
        status = "ok  " if ok else "FAIL"
        detail = f"expected={expected} got={got}" if not ok else expected
        print(f"{status} [{Path(path).name} #{idx:02d}] ({detail:<28}) {v['description']}")
    return passed, total


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify P2MR + ML-DSA spend vectors offline.")
    parser.add_argument("files", nargs="*", help="Vector JSON file(s) to check")
    parser.add_argument(
        "--bip360",
        choices=("0.12", "0.13"),
        default="0.13",
        help="BIP-360 depth-zero rule version (default: 0.13)",
    )
    args = parser.parse_args()

    files = args.files or [p for p in DEFAULT_FILES if Path(p).exists()]
    if not files:
        sys.exit("no vector files found")

    passed = total = 0
    for path in files:
        p, t = verify_vector_file(path, bip360_version=args.bip360)
        passed += p
        total += t
    print(f"\n{passed}/{total} spend vectors match (BIP-360 {args.bip360})")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
