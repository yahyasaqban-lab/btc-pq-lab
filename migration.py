"""How long would it take to move Bitcoin's coins to quantum-resistant outputs?

Moving a coin is spent with today's (ECDSA/Schnorr) signature, so the migration
transaction itself is small. The bottleneck is block space: every UTXO that
moves needs its own input. This model counts the block space, the time and the
total fees for that.

UTXO counts are measured from a mainnet UTXO snapshot at block 978,784
(2026-12-04) with exposed_utxos.py; see results/exposed_utxos.txt. "Exposed"
means the output script itself reveals a public key (P2TR, P2PK, bare
multisig); reused hidden-key addresses are not counted.
"""

BLOCK_VB = 1_000_000
BLOCKS_PER_DAY = 144
FEE_RATE = 10  # sat/vB

# Measured UTXO counts by output type at block 978,784
COUNTS = {"P2TR": 52_305_647, "P2WPKH": 49_690_901, "P2PKH": 43_033_873,
          "P2SH": 11_409_800, "P2WSH": 2_823_829, "P2MS": 2_568_852,
          "P2PK": 44_891}
EXPOSED = ("P2TR", "P2MS", "P2PK")

# Input size in vB when spent with today's signatures (P2SH taken as
# P2SH-P2WPKH, P2WSH as 2-of-3, P2MS as 1-of-3 bare multisig)
INPUT_VB = {"P2TR": 57.5, "P2WPKH": 68, "P2PKH": 148, "P2SH": 91,
            "P2WSH": 104.5, "P2MS": 115, "P2PK": 114}


def avg_input(types) -> float:
    n = sum(COUNTS[t] for t in types)
    return sum(INPUT_VB[t] * COUNTS[t] for t in types) / n


TX_OVERHEAD = 10.5   # version, counts, locktime, segwit marker
P2MR_OUTPUT = 43     # 8 value + 1 len + 34 script (OP_2 <32-byte root>)

SCENARIOS = {  # name: types to migrate
    f"exposed only ({sum(COUNTS[t] for t in EXPOSED)/1e6:.1f}M UTXOs)": EXPOSED,
    f"whole UTXO set ({sum(COUNTS.values())/1e6:.1f}M UTXOs)": tuple(COUNTS),
}
BATCH = {"1 coin per tx": 1, "5 coins per tx (batched)": 5}
BLOCK_SHARE = [0.25, 0.50, 1.00]  # share of each block given to migration


def main() -> None:
    for strategy, k in BATCH.items():
        print(f"== {strategy} ==")
        print(f"{'scenario':<34}{'vB/coin':>8}{'fees BTC':>10}"
              + "".join(f"{f'{int(s*100)}% of blocks':>16}" for s in BLOCK_SHARE))
        for name, types in SCENARIOS.items():
            n = sum(COUNTS[t] for t in types)
            vb = avg_input(types) + (TX_OVERHEAD + P2MR_OUTPUT) / k
            total_vb = n * vb
            fees_btc = total_vb * FEE_RATE / 1e8
            cols = "".join(f"{total_vb / (BLOCK_VB * sh) / BLOCKS_PER_DAY:>11.0f} days"
                           for sh in BLOCK_SHARE)
            print(f"{name:<34}{vb:>8.0f}{fees_btc:>10,.0f}{cols}")
        print()
    print(f"Fees at a flat {FEE_RATE} sat/vB; a real rush would push the rate far higher.")
    p2tr_vb = INPUT_VB["P2TR"] + (TX_OVERHEAD + P2MR_OUTPUT) / 5
    print(f"Average P2TR UTXO holds {206_362.73e8 / COUNTS['P2TR']:,.0f} sat; moving one costs "
          f"~{p2tr_vb * FEE_RATE:,.0f} sat in fees.\n"
          "P2TR is 95% of exposed UTXOs but 11% of exposed BTC; P2PK is 0.08% of UTXOs and 89% of BTC.")


if __name__ == "__main__":
    main()
