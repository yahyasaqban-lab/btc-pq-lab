"""How long would it take to move Bitcoin's coins to quantum-resistant outputs?

Moving a coin is spent with today's (ECDSA/Schnorr) signature, so the migration
transaction itself is small. The bottleneck is block space: every UTXO that
moves needs its own input. This model counts the block space, the time, the
total fees, and the economic dust cutoff across fee rates.

Default UTXO counts are measured from a mainnet UTXO snapshot at block 978,844
(2026-12-05) with exposed_utxos.py; see results/exposed_utxos.txt. You can also
pass live output from `exposed_utxos.py --json` via `--snapshot-json`.

Usage:
  uv run python migration.py
  uv run python migration.py --fee-rate 50
  uv run python migration.py --snapshot-json results/exposed_utxos.json --json
"""

from __future__ import annotations

import argparse
import json

BLOCK_VB = 1_000_000
BLOCKS_PER_DAY = 144
DEFAULT_FEE_RATE = 10  # sat/vB

# Measured UTXO counts & value buckets at block 978,844 (results/exposed_utxos.txt)
BUCKET_EDGES = [0, 1_000, 10_000, 100_000, 1_000_000, 100_000_000, 10_000_000_000]
DEFAULT_COUNTS = {
    "P2TR": 52_301_798,
    "P2WPKH": 49_676_804,
    "P2PKH": 43_032_201,
    "P2SH": 11_400_046,
    "P2WSH": 2_824_453,
    "P2MS": 2_568_857,
    "P2PK": 44_863,
}
# Exposed UTXOs [count, btc_approx] per bucket from results/exposed_utxos.txt
DEFAULT_EXPOSED_BUCKETS = {
    "P2TR": [
        (45_720_772, 223), (3_777_582, 112), (1_989_767, 486),
        (526_225, 1_669), (268_480, 25_983), (18_741, 100_201), (231, 71_130),
    ],
    "P2MS": [
        (2_098_829, 17), (424_075, 29), (45_686, 5),
        (124, 0), (139, 11), (4, 6), (0, 0),
    ],
    "P2PK": [
        (511, 0), (633, 0), (7_458, 1),
        (1_123, 6), (1_024, 141), (34_092, 1_697_175), (22, 10_046),
    ],
}

EXPOSED = ("P2TR", "P2MS", "P2PK")

# Input size in vB when spent with today's signatures (P2SH taken as
# P2SH-P2WPKH, P2WSH as 2-of-3, P2MS as 1-of-3 bare multisig)
INPUT_VB = {
    "P2TR": 57.5,
    "P2WPKH": 68.0,
    "P2PKH": 148.0,
    "P2SH": 91.0,
    "P2WSH": 104.5,
    "P2MS": 115.0,
    "P2PK": 114.0,
}

TX_OVERHEAD = 10.5   # version, counts, locktime, segwit marker
P2MR_OUTPUT = 43.0   # 8 value + 1 len + 34 script (OP_2 <32-byte root>)
BATCH = {"1 coin per tx": 1, "5 coins per tx (batched)": 5}
BLOCK_SHARE = [0.25, 0.50, 1.00]
SENSITIVITY_RATES = [10, 50, 200, 500]  # sat/vB


def avg_input(counts: dict[str, int]) -> float:
    total = sum(counts.values())
    if total == 0:
        return 0.0
    return sum(INPUT_VB[t] * n for t, n in counts.items()) / total


def load_snapshot(path: str) -> tuple[dict[str, int], dict[str, list[tuple[int, float]]]]:
    """Load `exposed_utxos.py --json` output into `(counts, exposed_buckets)`."""
    with open(path) as f:
        data = json.load(f)
    key_map = {"P2MS (bare multisig)": "P2MS"}
    counts: dict[str, int] = {}
    exposed_buckets: dict[str, list[tuple[int, float]]] = {}
    for raw_kind, info in data["by_type"].items():
        kind = key_map.get(raw_kind, raw_kind)
        if kind in INPUT_VB:
            counts[kind] = int(info["utxos"])
        if kind in EXPOSED:
            exposed_buckets[kind] = [(int(n), s / 1e8) for n, s in info["buckets"]]
    return counts, exposed_buckets


def _counts_ge_bucket(exposed_buckets: dict[str, list[tuple[int, float]]], min_idx: int) -> dict[str, int]:
    return {
        t: sum(n for n, _ in buckets[min_idx:])
        for t, buckets in exposed_buckets.items()
        if sum(n for n, _ in buckets[min_idx:]) > 0
    }


def compute_model(
    counts: dict[str, int],
    exposed_buckets: dict[str, list[tuple[int, float]]],
    fee_rate: int = DEFAULT_FEE_RATE,
) -> dict:
    exposed_all = {t: counts[t] for t in EXPOSED if counts.get(t, 0) > 0}
    exposed_ge_1k = _counts_ge_bucket(exposed_buckets, 1)
    exposed_ge_10k = _counts_ge_bucket(exposed_buckets, 2)

    scenarios = {
        f"whole UTXO set ({sum(counts.values()) / 1e6:.1f}M)": counts,
        f"all exposed ({sum(exposed_all.values()) / 1e6:.1f}M)": exposed_all,
        f"exposed >= 1,000 sat ({sum(exposed_ge_1k.values()) / 1e6:.1f}M)": exposed_ge_1k,
        f"exposed >= 10,000 sat ({sum(exposed_ge_10k.values()) / 1e6:.1f}M)": exposed_ge_10k,
    }

    strategies = {}
    for strategy, k in BATCH.items():
        rows = []
        for name, sc_counts in scenarios.items():
            n = sum(sc_counts.values())
            if n == 0:
                continue
            vb = avg_input(sc_counts) + (TX_OVERHEAD + P2MR_OUTPUT) / k
            total_vb = n * vb
            fees_btc = total_vb * fee_rate / 1e8
            days = {
                f"{int(sh * 100)}%": total_vb / (BLOCK_VB * sh) / BLOCKS_PER_DAY
                for sh in BLOCK_SHARE
            }
            rows.append({
                "scenario": name,
                "utxos": n,
                "vb_per_coin": vb,
                "total_vb": total_vb,
                "fees_btc": fees_btc,
                "days_by_share": days,
            })
        strategies[strategy] = rows

    # Fee-rate sensitivity & automatic dust cutoff (5-coin batching, 50% block space)
    sensitivity = []
    batch_k = 5
    for rate in SENSITIVITY_RATES:
        # Estimate cost of spending an exposed UTXO (~70 vB batched) and find the first
        # bucket whose lower bound exceeds that migration fee.
        est_cost_sat = int(round((INPUT_VB["P2TR"] + (TX_OVERHEAD + P2MR_OUTPUT) / batch_k) * rate))
        cutoff_idx = next((i for i, edge in enumerate(BUCKET_EDGES) if edge >= est_cost_sat), len(BUCKET_EDGES) - 1)
        econ_counts = _counts_ge_bucket(exposed_buckets, cutoff_idx)
        n_econ = sum(econ_counts.values())
        btc_econ = sum(btc for b in exposed_buckets.values() for _, btc in b[cutoff_idx:])
        vb_coin = avg_input(econ_counts) + (TX_OVERHEAD + P2MR_OUTPUT) / batch_k if n_econ else 0.0
        total_vb = n_econ * vb_coin
        sensitivity.append({
            "fee_rate_sat_vb": rate,
            "min_move_cost_sat": est_cost_sat,
            "bucket_cutoff_sat": BUCKET_EDGES[cutoff_idx],
            "economical_utxos": n_econ,
            "economical_btc": btc_econ,
            "fees_btc": total_vb * rate / 1e8,
            "days_at_50pct": total_vb / (BLOCK_VB * 0.50) / BLOCKS_PER_DAY,
        })

    return {
        "fee_rate_sat_vb": fee_rate,
        "strategies": strategies,
        "fee_sensitivity_5x_batched": sensitivity,
    }


def print_model(model: dict, show_sensitivity: bool = True) -> None:
    fee_rate = model["fee_rate_sat_vb"]
    for strategy, rows in model["strategies"].items():
        print(f"== {strategy} ==")
        print(
            f"{'scenario':<36}{'vB/coin':>8}{'fees BTC':>10}"
            + "".join(f"{f'{int(s * 100)}% of blocks':>16}" for s in BLOCK_SHARE)
        )
        for r in rows:
            cols = "".join(
                f"{r['days_by_share'][f'{int(sh * 100)}%']:>11.1f} days"
                for sh in BLOCK_SHARE
            )
            print(f"{r['scenario']:<36}{r['vb_per_coin']:>8.0f}{r['fees_btc']:>10,.0f}{cols}")
        print()

    if show_sensitivity:
        print("== Fee-rate sensitivity & economic dust cutoff (exposed UTXOs, 5x batched, 50% blocks) ==")
        hdr = (
            f"{'fee sat/vB':>10}{'move cost':>12}{'cutoff bucket':>15}"
            f"{'econ UTXOs':>14}{'econ BTC':>13}{'total fees':>13}{'days @50%':>11}"
        )
        print(hdr)
        print("-" * len(hdr))
        for s in model["fee_sensitivity_5x_batched"]:
            move_cost = f"{s['min_move_cost_sat']:,} sat"
            cutoff = f">={s['bucket_cutoff_sat']:,} sat"
            fees_str = f"{s['fees_btc']:,.0f} BTC"
            print(
                f"{s['fee_rate_sat_vb']:>10}"
                f"{move_cost:>12}"
                f"{cutoff:>15}"
                f"{s['economical_utxos']:>14,}"
                f"{s['economical_btc']:>13,.0f}"
                f"{fees_str:>13}"
                f"{s['days_at_50pct']:>11.1f}"
            )
        print()

    print(f"Baseline fees at {fee_rate} sat/vB; a real rush pushes rates higher and strands more dust.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Model Bitcoin post-quantum UTXO migration time and fees.")
    parser.add_argument("--snapshot-json", metavar="PATH", help="JSON summary produced by exposed_utxos.py --json")
    parser.add_argument("--fee-rate", type=int, default=DEFAULT_FEE_RATE, help="Baseline fee rate in sat/vB (default: 10)")
    parser.add_argument("--no-sensitivity", action="store_true", help="Omit the fee-rate sensitivity table")
    parser.add_argument("--json", action="store_true", help="Print model output as JSON")
    args = parser.parse_args()

    if args.snapshot_json:
        counts, exposed_buckets = load_snapshot(args.snapshot_json)
    else:
        counts, exposed_buckets = DEFAULT_COUNTS, DEFAULT_EXPOSED_BUCKETS

    model = compute_model(counts, exposed_buckets, fee_rate=args.fee_rate)
    if args.json:
        print(json.dumps(model, indent=2))
    else:
        print_model(model, show_sensitivity=not args.no_sensitivity)


if __name__ == "__main__":
    main()
