"""How long would it take to move Bitcoin's coins to quantum-resistant outputs?

Moving a coin is spent with today's (ECDSA/Schnorr) signature, so the migration
transaction itself is small. The bottleneck is block space: every UTXO that
moves needs its own input. This model counts the block space, the time and the
total fees for that.

All UTXO counts below are assumptions, not measurements: no public source gives
the number of UTXOs (as opposed to BTC) with exposed public keys.
"""

BLOCK_VB = 1_000_000
BLOCKS_PER_DAY = 144
FEE_RATE = 10  # sat/vB

# Input sizes in vB by output type being spent (spent with today's signatures)
INPUT_VB = {"P2PKH (legacy)": 148, "P2WPKH (segwit)": 68, "P2TR (taproot)": 57.5}
MIX = {"P2PKH (legacy)": 0.30, "P2WPKH (segwit)": 0.50, "P2TR (taproot)": 0.20}  # assumption
AVG_INPUT = sum(INPUT_VB[k] * w for k, w in MIX.items())

TX_OVERHEAD = 10.5   # version, counts, locktime, segwit marker
P2MR_OUTPUT = 43     # 8 value + 1 len + 34 script (OP_2 <32-byte root>)

# vB per migrated UTXO
PER_UTXO = {
    "1 coin per tx": AVG_INPUT + TX_OVERHEAD + P2MR_OUTPUT,
    "5 coins per tx (batched)": AVG_INPUT + (TX_OVERHEAD + P2MR_OUTPUT) / 5,
}

SCENARIOS = {  # UTXOs to migrate (assumptions)
    "exposed only, low (10M UTXOs)": 10_000_000,
    "exposed only, high (40M UTXOs)": 40_000_000,
    "whole UTXO set (~164M, Nov 2026)": 164_000_000,
}
BLOCK_SHARE = [0.25, 0.50, 1.00]  # share of each block given to migration


def main() -> None:
    print(f"Average input: {AVG_INPUT:.1f} vB (mix: "
          + ", ".join(f"{k} {w:.0%}" for k, w in MIX.items()) + ")\n")
    for strategy, vb in PER_UTXO.items():
        print(f"== {strategy}: {vb:.0f} vB per coin ==")
        print(f"{'scenario':<34}{'fees BTC':>10}" + "".join(f"{f'{int(s*100)}% of blocks':>16}" for s in BLOCK_SHARE))
        for name, n in SCENARIOS.items():
            total_vb = n * vb
            fees_btc = total_vb * FEE_RATE / 1e8
            cols = ""
            for share in BLOCK_SHARE:
                days = total_vb / (BLOCK_VB * share) / BLOCKS_PER_DAY
                cols += f"{days:>11.0f} days"
            print(f"{name:<34}{fees_btc:>10,.0f}{cols}")
        print()
    print(f"Fees at a flat {FEE_RATE} sat/vB; a real rush would push the rate far higher.")


if __name__ == "__main__":
    main()
