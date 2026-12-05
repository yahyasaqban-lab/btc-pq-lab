"""How long would it take to move Bitcoin's coins to quantum-resistant outputs?

Moving a coin is spent with today's (ECDSA/Schnorr) signature, so the migration
transaction itself is small. The bottleneck is block space: every UTXO that
moves needs its own input. This model counts the block space, the time and the
total fees for that.

UTXO counts are measured from a mainnet UTXO snapshot at block 978,844
(2026-12-05) with exposed_utxos.py; see results/exposed_utxos.txt. "Exposed"
means the output script itself reveals a public key (P2TR, P2PK, bare
multisig); reused hidden-key addresses are not counted.
"""

BLOCK_VB = 1_000_000
BLOCKS_PER_DAY = 144
FEE_RATE = 10  # sat/vB

# Measured UTXO counts by output type at block 978,844
COUNTS = {"P2TR": 52_301_798, "P2WPKH": 49_676_804, "P2PKH": 43_032_201,
          "P2SH": 11_400_046, "P2WSH": 2_824_453, "P2MS": 2_568_857,
          "P2PK": 44_863}
EXPOSED = ("P2TR", "P2MS", "P2PK")
# Exposed UTXOs at or above a value threshold (from the value buckets)
EXPOSED_GE_1K = {"P2TR": 6_581_026, "P2MS": 470_028, "P2PK": 44_352}
EXPOSED_GE_10K = {"P2TR": 2_803_444, "P2MS": 45_953, "P2PK": 43_719}

# Input size in vB when spent with today's signatures (P2SH taken as
# P2SH-P2WPKH, P2WSH as 2-of-3, P2MS as 1-of-3 bare multisig)
INPUT_VB = {"P2TR": 57.5, "P2WPKH": 68, "P2PKH": 148, "P2SH": 91,
            "P2WSH": 104.5, "P2MS": 115, "P2PK": 114}


def avg_input(counts: dict) -> float:
    return sum(INPUT_VB[t] * n for t, n in counts.items()) / sum(counts.values())


TX_OVERHEAD = 10.5   # version, counts, locktime, segwit marker
P2MR_OUTPUT = 43     # 8 value + 1 len + 34 script (OP_2 <32-byte root>)

EXPOSED_ALL = {t: COUNTS[t] for t in EXPOSED}
SCENARIOS = {  # name: UTXO counts by type
    f"whole UTXO set ({sum(COUNTS.values())/1e6:.1f}M)": COUNTS,
    f"all exposed ({sum(EXPOSED_ALL.values())/1e6:.1f}M)": EXPOSED_ALL,
    f"exposed >= 1,000 sat ({sum(EXPOSED_GE_1K.values())/1e6:.1f}M)": EXPOSED_GE_1K,
    f"exposed >= 10,000 sat ({sum(EXPOSED_GE_10K.values())/1e6:.1f}M)": EXPOSED_GE_10K,
}
BATCH = {"1 coin per tx": 1, "5 coins per tx (batched)": 5}
BLOCK_SHARE = [0.25, 0.50, 1.00]  # share of each block given to migration


def main() -> None:
    for strategy, k in BATCH.items():
        print(f"== {strategy} ==")
        print(f"{'scenario':<36}{'vB/coin':>8}{'fees BTC':>10}"
              + "".join(f"{f'{int(s*100)}% of blocks':>16}" for s in BLOCK_SHARE))
        for name, counts in SCENARIOS.items():
            n = sum(counts.values())
            vb = avg_input(counts) + (TX_OVERHEAD + P2MR_OUTPUT) / k
            total_vb = n * vb
            fees_btc = total_vb * FEE_RATE / 1e8
            cols = "".join(f"{total_vb / (BLOCK_VB * sh) / BLOCKS_PER_DAY:>11.0f} days"
                           for sh in BLOCK_SHARE)
            print(f"{name:<36}{vb:>8.0f}{fees_btc:>10,.0f}{cols}")
        print()
    print(f"Fees at a flat {FEE_RATE} sat/vB; a real rush would push the rate far higher.")
    print("87% of exposed UTXOs hold under 1,000 sat (240 BTC in total), less than it costs\n"
          "to move them; 34,092 P2PK outputs of 1-100 BTC hold 1.70M of the 1.91M exposed BTC.")


if __name__ == "__main__":
    main()
