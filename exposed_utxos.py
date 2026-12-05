"""Count UTXOs whose public key is already visible on-chain, from a real UTXO set.

Reads the snapshot written by Bitcoin Core's `dumptxoutset` and classifies every
output by script type. "Structurally exposed" outputs show a public key in the
output itself, so a quantum attacker could target them today:
  - P2PK (compressed or uncompressed)
  - P2TR (the output key is a public key)
  - bare multisig (P2MS)

Hidden-key types (P2PKH, P2WPKH, P2SH, P2WSH) are exposed only if the same
address was spent from before (reuse). That needs spending history, which the
UTXO set does not hold, so those are reported separately as "hidden".

Usage:
  bitcoin-cli dumptxoutset /path/utxo.dat latest
  uv run python exposed_utxos.py /path/utxo.dat
"""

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


def read_script(f) -> tuple[str, int]:
    """Return (type, raw script length) from CompressedScript."""
    size = read_varint(f)
    if size == 0:
        f.read(20); return "P2PKH", 25
    if size == 1:
        f.read(20); return "P2SH", 23
    if size in (2, 3):
        f.read(32); return "P2PK", 35
    if size in (4, 5):
        f.read(32); return "P2PK", 67
    script = f.read(size - 6)
    return classify(script), len(script)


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
    if n == 67 and s[0] == 65 and s[-1] == 0xAC or n == 35 and s[0] == 33 and s[-1] == 0xAC:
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
BUCKET_NAMES = ["<1k sat", "1k-10k", "10k-100k", "100k-1M", "1M sat-1 BTC",
                "1-100 BTC", ">=100 BTC"]


def bucket(value: int) -> int:
    i = 0
    while i + 1 < len(BUCKETS) and value >= BUCKETS[i + 1]:
        i += 1
    return i


def scan(path: str):
    count, sats = Counter(), defaultdict(int)
    hist = defaultdict(lambda: [[0, 0] for _ in BUCKETS])  # kind -> [[n, sats]]
    with open(path, "rb") as f:
        if f.read(5) != SNAPSHOT_MAGIC:
            sys.exit("not a dumptxoutset snapshot (needs Bitcoin Core 28+)")
        version, = struct.unpack("<H", f.read(2))
        f.read(4)                                  # network magic
        base = f.read(32)[::-1].hex()
        total, = struct.unpack("<Q", f.read(8))
        seen = 0
        while seen < total:
            f.read(32)                             # txid
            for _ in range(read_compact_size(f)):
                read_compact_size(f)               # vout
                read_varint(f)                     # height * 2 + coinbase
                value = decompress_amount(read_varint(f))
                kind, _ = read_script(f)
                count[kind] += 1
                sats[kind] += value
                h = hist[kind][bucket(value)]
                h[0] += 1
                h[1] += value
                seen += 1
                if seen % 10_000_000 == 0:
                    print(f"  ... {seen:,} / {total:,}", file=sys.stderr)
    return version, base, total, count, sats, hist


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    version, base, total, count, sats, hist = scan(sys.argv[1])
    print(f"Snapshot v{version} at block {base}")
    print(f"{total:,} UTXOs, {sum(sats.values()) / 1e8:,.2f} BTC\n")
    print(f"{'type':<24}{'UTXOs':>14}{'BTC':>18}  exposure")
    for kind, n in count.most_common():
        tag = "EXPOSED" if kind in EXPOSED else "hidden" if kind in HIDDEN else ""
        print(f"{kind:<24}{n:>14,}{sats[kind] / 1e8:>18,.2f}  {tag}")
    en = sum(count[k] for k in EXPOSED)
    eb = sum(sats[k] for k in EXPOSED) / 1e8
    print(f"\nStructurally exposed: {en:,} UTXOs ({en / total:.1%}), {eb:,.2f} BTC")
    print("Reused hidden-key addresses add more; this scan cannot see reuse.")

    print("\nValue distribution (UTXOs / BTC per bucket)")
    print(f"{'type':<24}" + "".join(f"{b:>22}" for b in BUCKET_NAMES))
    for kind, _ in count.most_common():
        if kind not in EXPOSED | HIDDEN:
            continue
        row = "".join(f"{f'{n:,} / {v / 1e8:,.0f}':>22}" for n, v in hist[kind])
        print(f"{kind:<24}{row}")
    ex = [[sum(hist[k][i][j] for k in EXPOSED) for j in (0, 1)] for i in range(len(BUCKETS))]
    print(f"{'EXPOSED total':<24}" + "".join(f"{f'{n:,} / {v / 1e8:,.0f}':>22}" for n, v in ex))
    worth = sum(n for n, _ in ex[1:])
    print(f"\nExposed UTXOs worth at least 1,000 sat: {worth:,} ({worth / en:.1%} of exposed)")


if __name__ == "__main__":
    main()
