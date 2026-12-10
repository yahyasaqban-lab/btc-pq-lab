"""Count UTXOs whose public key is already visible on-chain, from a real UTXO set.

Reads the snapshot written by Bitcoin Core's `dumptxoutset` and classifies every
output by script type, value bucket, and creation-height era cohort.

"Structurally exposed" outputs show a public key in the output itself, so a
quantum attacker could target them today:
  - P2PK (compressed or uncompressed)
  - P2TR (the output key is a public key)
  - bare multisig (P2MS)

Hidden-key types (P2PKH, P2WPKH, P2SH, P2WSH) are exposed only if the same
address was spent from before (reuse). That needs spending history, which the
UTXO set does not hold, so those are reported separately as "hidden".

Usage:
  bitcoin-cli dumptxoutset /path/utxo.dat latest
  uv run python exposed_utxos.py /path/utxo.dat
  uv run python exposed_utxos.py /path/utxo.dat --json results/exposed_utxos.json
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from collections import Counter, defaultdict

SNAPSHOT_MAGIC = b"utxo\xff"


def read_varint(f) -> int:
    """Bitcoin Core's serialize.h VARINT (MSB base-128, +1 per continuation)."""
    n = 0
    while True:
        b = f.read(1)[0]
        n = (n << 7) | (b & 0x7F)
        if b & 0x80:
            n += 1
        else:
            return n


def read_compact_size(f) -> int:
    b = f.read(1)[0]
    if b < 0xFD:
        return b
    return int.from_bytes(f.read({0xFD: 2, 0xFE: 4, 0xFF: 8}[b]), "little")


def decompress_amount(x: int) -> int:
    if x == 0:
        return 0
    x -= 1
    e = x % 10
    x //= 10
    if e < 9:
        d = x % 9 + 1
        x //= 9
        n = x * 10 + d
    else:
        n = x + 1
    return n * 10 ** e


def read_script(f) -> tuple[str, int, str | None]:
    """Return `(type, raw_script_len, subtype)` from CompressedScript."""
    size = read_varint(f)
    if size == 0:
        f.read(20)
        return "P2PKH", 25, None
    if size == 1:
        f.read(20)
        return "P2SH", 23, None
    if size in (2, 3):
        f.read(32)
        return "P2PK", 35, "compressed"
    if size in (4, 5):
        f.read(32)
        return "P2PK", 67, "uncompressed"
    script = f.read(size - 6)
    kind = classify(script)
    subtype = None
    if kind == "P2PK":
        subtype = "compressed" if len(script) == 35 else "uncompressed"
    return kind, len(script), subtype


def classify(s: bytes) -> str:
    n = len(s)
    if n == 22 and s[0] == 0x00 and s[1] == 20:
        return "P2WPKH"
    if n == 34 and s[0] == 0x00 and s[1] == 32:
        return "P2WSH"
    if n == 34 and s[0] == 0x51 and s[1] == 32:
        return "P2TR"
    if n == 4 and s[0] == 0x51 and s[1] == 2 and s[2:] == b"\x4e\x73":
        return "P2A (anchor)"
    if n and s[0] == 0x6A:
        return "OP_RETURN"
    if (n == 67 and s[0] == 65 and s[-1] == 0xAC) or (n == 35 and s[0] == 33 and s[-1] == 0xAC):
        return "P2PK"
    if n and s[-1] == 0xAE and 0x51 <= s[0] <= 0x60:
        return "P2MS (bare multisig)"
    if n and 0x51 <= s[0] <= 0x60 and n >= 4 and s[1] == n - 2:
        return "other witness version"
    return "non-standard"


EXPOSED = {"P2PK", "P2TR", "P2MS (bare multisig)"}
HIDDEN = {"P2PKH", "P2SH", "P2WPKH", "P2WSH"}

# Value buckets in sat (lower bounds). Moving one coin costs ~700 sat at
# 10 sat/vB, so the first bucket is coins worth less than the move itself.
BUCKETS = [0, 1_000, 10_000, 100_000, 1_000_000, 100_000_000, 10_000_000_000]
BUCKET_NAMES = [
    "<1k sat", "1k-10k", "10k-100k", "100k-1M", "1M sat-1 BTC", "1-100 BTC", ">=100 BTC",
]

# Creation block-height eras (approximate Bitcoin history milestones)
ERAS = [0, 100_000, 481_824, 709_632, 840_000]
ERA_NAMES = [
    "2009-2010 (<100k)",
    "2011-SegWit (100k-481k)",
    "SegWit-Taproot (481k-709k)",
    "Taproot-4th halving (709k-840k)",
    "Post-4th halving (>=840k)",
]


def _bin_index(val: int, edges: list[int]) -> int:
    i = 0
    while i + 1 < len(edges) and val >= edges[i + 1]:
        i += 1
    return i


def bucket(value: int) -> int:
    return _bin_index(value, BUCKETS)


def era_bucket(height: int) -> int:
    return _bin_index(height, ERAS)


def scan(path: str) -> dict:
    count: Counter[str] = Counter()
    sats: defaultdict[str, int] = defaultdict(int)
    hist = defaultdict(lambda: [[0, 0] for _ in BUCKETS])     # kind -> [[n, sats]]
    era_hist = defaultdict(lambda: [[0, 0] for _ in ERAS])    # kind -> [[n, sats]]
    coinbase_exposed = [0, 0]                                 # [n, sats]
    p2pk_subtypes: defaultdict[str, list[int]] = defaultdict(lambda: [0, 0])

    with open(path, "rb") as f:
        if f.read(5) != SNAPSHOT_MAGIC:
            sys.exit("not a dumptxoutset snapshot (needs Bitcoin Core 28+)")
        version, = struct.unpack("<H", f.read(2))
        f.read(4)  # network magic
        base = f.read(32)[::-1].hex()
        total, = struct.unpack("<Q", f.read(8))
        seen = 0
        while seen < total:
            f.read(32)  # txid
            for _ in range(read_compact_size(f)):
                read_compact_size(f)  # vout
                code = read_varint(f)
                height = code >> 1
                is_coinbase = bool(code & 1)
                value = decompress_amount(read_varint(f))
                kind, _, subtype = read_script(f)
                count[kind] += 1
                sats[kind] += value
                h = hist[kind][bucket(value)]
                h[0] += 1
                h[1] += value
                if kind in EXPOSED:
                    eh = era_hist[kind][era_bucket(height)]
                    eh[0] += 1
                    eh[1] += value
                    if is_coinbase:
                        coinbase_exposed[0] += 1
                        coinbase_exposed[1] += value
                if kind == "P2PK" and subtype:
                    p2pk_subtypes[subtype][0] += 1
                    p2pk_subtypes[subtype][1] += value
                seen += 1
                if seen % 10_000_000 == 0:
                    print(f"  ... {seen:,} / {total:,}", file=sys.stderr)

    return {
        "version": version,
        "block_hash": base,
        "total_utxos": total,
        "total_sats": sum(sats.values()),
        "bucket_edges_sat": BUCKETS,
        "bucket_names": BUCKET_NAMES,
        "era_edges_height": ERAS,
        "era_names": ERA_NAMES,
        "by_type": {
            kind: {
                "utxos": n,
                "sats": sats[kind],
                "exposure": "exposed" if kind in EXPOSED else "hidden" if kind in HIDDEN else "other",
                "buckets": hist[kind],
            }
            for kind, n in count.most_common()
        },
        "exposed_by_era": {kind: era_hist[kind] for kind in sorted(EXPOSED) if kind in era_hist},
        "exposed_coinbase": {"utxos": coinbase_exposed[0], "sats": coinbase_exposed[1]},
        "p2pk_subtypes": {k: {"utxos": v[0], "sats": v[1]} for k, v in p2pk_subtypes.items()},
    }


def print_summary(data: dict) -> None:
    total = data["total_utxos"]
    by_type = data["by_type"]
    print(f"Snapshot v{data['version']} at block {data['block_hash']}")
    print(f"{total:,} UTXOs, {data['total_sats'] / 1e8:,.2f} BTC\n")
    print(f"{'type':<24}{'UTXOs':>14}{'BTC':>18}  exposure")
    for kind, info in by_type.items():
        tag = "EXPOSED" if info["exposure"] == "exposed" else "hidden" if info["exposure"] == "hidden" else ""
        print(f"{kind:<24}{info['utxos']:>14,}{info['sats'] / 1e8:>18,.2f}  {tag}")

    en = sum(info["utxos"] for info in by_type.values() if info["exposure"] == "exposed")
    eb = sum(info["sats"] for info in by_type.values() if info["exposure"] == "exposed") / 1e8
    print(f"\nStructurally exposed: {en:,} UTXOs ({en / total:.1%}), {eb:,.2f} BTC")
    print("Reused hidden-key addresses add more; this scan cannot see reuse.")

    print("\nValue distribution (UTXOs / BTC per bucket)")
    print(f"{'type':<24}" + "".join(f"{b:>22}" for b in BUCKET_NAMES))
    for kind, info in by_type.items():
        if info["exposure"] not in ("exposed", "hidden"):
            continue
        row = "".join(f"{f'{n:,} / {v / 1e8:,.0f}':>22}" for n, v in info["buckets"])
        print(f"{kind:<24}{row}")
    ex = [
        [sum(by_type[k]["buckets"][i][j] for k in EXPOSED if k in by_type) for j in (0, 1)]
        for i in range(len(BUCKETS))
    ]
    print(f"{'EXPOSED total':<24}" + "".join(f"{f'{n:,} / {v / 1e8:,.0f}':>22}" for n, v in ex))
    worth = sum(n for n, _ in ex[1:])
    if en:
        print(f"\nExposed UTXOs worth at least 1,000 sat: {worth:,} ({worth / en:.1%} of exposed)")

    cb = data["exposed_coinbase"]
    if cb["utxos"]:
        print(f"Exposed coinbase UTXOs: {cb['utxos']:,} ({cb['sats'] / 1e8:,.2f} BTC)")
    if data["p2pk_subtypes"]:
        parts = [
            f"{k}: {v['utxos']:,} ({v['sats'] / 1e8:,.2f} BTC)"
            for k, v in sorted(data["p2pk_subtypes"].items())
        ]
        print("P2PK breakdown: " + ", ".join(parts))

    if data["exposed_by_era"]:
        print("\nExposed UTXOs by creation era (UTXOs / BTC)")
        print(f"{'type':<24}" + "".join(f"{e:>28}" for e in ERA_NAMES))
        for kind, eras in data["exposed_by_era"].items():
            row = "".join(f"{f'{n:,} / {v / 1e8:,.0f}':>28}" for n, v in eras)
            print(f"{kind:<24}{row}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Scan a Bitcoin Core dumptxoutset snapshot for exposed public keys.")
    parser.add_argument("snapshot", help="Path to dumptxoutset snapshot file")
    parser.add_argument("--json", dest="out_json", metavar="PATH", help="Write structured JSON output to PATH")
    args = parser.parse_args()

    data = scan(args.snapshot)
    print_summary(data)
    if args.out_json:
        with open(args.out_json, "w") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        print(f"\nWrote JSON summary to {args.out_json}", file=sys.stderr)


if __name__ == "__main__":
    main()
