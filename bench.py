"""What would quantum-resistant signatures cost Bitcoin?

Compares today's Schnorr (secp256k1) with NIST post-quantum signature schemes:
key/signature sizes, signing/verification speed (median & IQR after warm-up),
and the size, fee, and block throughput of a standard 1-input / 2-output spend.

Also compares concrete P2MR (BIP-360 0.13.0) ML-DSA-44 spend layouts:
Option A (leaf 0xc2) vs Option B (OP_CHECKSIG_MLDSA_CHUNKED under leaf 0xc0),
at depth 0 (single-leaf) and depth 1 (e.g., ML-DSA + SLH-DSA backup tree).

Usage:
  uv run python bench.py
  uv run python bench.py --fee-rate 25 --runs 100 --json results/bench.json
"""

import argparse
import csv
import json
import os
import statistics
import sys
import time

import oqs
from coincurve import PrivateKey

from btc_pq import (
    LEAF_PQ,
    LEAF_TAPSCRIPT,
    MAX_ELEMENT_TAPSCRIPT,
    MLDSA44_ALG,
    OP_CHECKSIG_MLDSA,
)
from btc_pq.p2mr import (
    compact_size,
    control_block,
    mldsa_chunked_script,
    mldsa_chunked_witness,
    push_data,
)

BLOCK_WEIGHT = 4_000_000
DEFAULT_FEE_RATE = 10  # sat/vB
DEFAULT_RUNS = 50
DEFAULT_WARMUP = 5

SCHEMES = [
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "Falcon-512",
    "Falcon-1024",
    "SLH_DSA_PURE_SHA2_128S",
    "SLH_DSA_PURE_SHA2_128F",
    "SLH_DSA_PURE_SHA2_256S",
]

# Non-witness bytes of a 1-in/2-out segwit v1/v2 tx:
# version 4 + vin count 1 + input 41 + vout count 1 + 2 outputs x 43 + locktime 4
BASE_BYTES = 4 + 1 + 41 + 1 + 2 * 43 + 4


def _witness_bytes(items: list[bytes]) -> int:
    return len(compact_size(len(items))) + sum(len(compact_size(len(x))) + len(x) for x in items)


def vbytes(witness_bytes: int) -> float:
    weight = BASE_BYTES * 4 + 2 + witness_bytes  # +2 = segwit marker/flag
    return weight / 4


def bench_fn(fn, runs: int, warmup: int) -> tuple[float, float]:
    """Return `(median_ms, iqr_ms)` over `runs` iterations after `warmup` calls."""
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1e3)
    med = statistics.median(samples)
    if len(samples) >= 4:
        q = statistics.quantiles(samples, n=4)
        iqr = q[2] - q[0]
    else:
        iqr = 0.0
    return med, iqr


def schnorr_row(msg: bytes, runs: int, warmup: int) -> dict:
    sk = PrivateKey()
    pk = sk.public_key_xonly
    sig = sk.sign_schnorr(msg)
    wit = _witness_bytes([sig])
    sign_med, sign_iqr = bench_fn(lambda: sk.sign_schnorr(msg), runs, warmup)
    ver_med, ver_iqr = bench_fn(lambda: pk.verify(sig, msg), runs, warmup)
    return {
        "name": "Schnorr (today)",
        "pk": 32,
        "sig": len(sig),
        "sign_ms": sign_med,
        "sign_iqr_ms": sign_iqr,
        "verify_ms": ver_med,
        "verify_iqr_ms": ver_iqr,
        "witness_bytes": wit,
        "vbytes": vbytes(wit),
        "exceeds_520": False,
    }


def pq_row(alg: str, msg: bytes, runs: int, warmup: int, depth: int = 0) -> dict:
    with oqs.Signature(alg) as s:
        pk = s.generate_keypair()
        sig = s.sign(msg)
        script = push_data(pk) + bytes([OP_CHECKSIG_MLDSA])
        ctrl = control_block(LEAF_PQ, [bytes(32)] * depth)
        wit = _witness_bytes([sig, script, ctrl])
        sign_med, sign_iqr = bench_fn(lambda: s.sign(msg), runs, warmup)
        with oqs.Signature(alg) as v:
            ver_med, ver_iqr = bench_fn(lambda: v.verify(msg, sig, pk), runs, warmup)
        return {
            "name": alg.replace("SLH_DSA_PURE_SHA2_", "SLH-DSA-"),
            "pk": len(pk),
            "sig": len(sig),
            "sign_ms": sign_med,
            "sign_iqr_ms": sign_iqr,
            "verify_ms": ver_med,
            "verify_iqr_ms": ver_iqr,
            "witness_bytes": wit,
            "vbytes": vbytes(wit),
            "exceeds_520": max(len(pk), len(sig)) > MAX_ELEMENT_TAPSCRIPT,
        }


def layout_rows(msg: bytes) -> list[dict]:
    """Exact 1-in/2-out witness sizes and vbytes for P2MR ML-DSA-44 spend layouts."""
    with oqs.Signature(MLDSA44_ALG) as s:
        pk = s.generate_keypair()
        sig = s.sign(msg)

    opt_a_script = push_data(pk) + bytes([OP_CHECKSIG_MLDSA])
    opt_b_script = mldsa_chunked_script(pk)
    opt_b_sig_items = mldsa_chunked_witness(sig)

    layouts = [
        ("Taproot Schnorr key-path (today)", [bytes(64)]),
        ("P2MR ML-DSA-44, depth 0, Option A (leaf 0xc2)", [sig, opt_a_script, control_block(LEAF_PQ)]),
        ("P2MR ML-DSA-44, depth 0, Option B (chunked 0xc0)", [*opt_b_sig_items, opt_b_script, control_block(LEAF_TAPSCRIPT)]),
        ("P2MR ML-DSA-44, depth 1, Option A (leaf 0xc2)", [sig, opt_a_script, control_block(LEAF_PQ, [bytes(32)])]),
        ("P2MR ML-DSA-44, depth 1, Option B (chunked 0xc0)", [*opt_b_sig_items, opt_b_script, control_block(LEAF_TAPSCRIPT, [bytes(32)])]),
    ]
    out = []
    for label, items in layouts:
        wb = _witness_bytes(items)
        vb = vbytes(wb)
        out.append({
            "layout": label,
            "witness_items": len(items),
            "witness_bytes": wb,
            "weight_wu": BASE_BYTES * 4 + 2 + wb,
            "vbytes": vb,
            "tx_per_block": BLOCK_WEIGHT // (BASE_BYTES * 4 + 2 + wb),
        })
    return out


def run_benchmark(fee_rate: int = DEFAULT_FEE_RATE, runs: int = DEFAULT_RUNS,
                  warmup: int = DEFAULT_WARMUP, depth: int = 0) -> dict:
    msg = os.urandom(32)
    enabled = set(oqs.get_enabled_sig_mechanisms())
    schemes = [s for s in SCHEMES if s in enabled]
    rows = [schnorr_row(msg, runs, warmup)] + [pq_row(a, msg, runs, warmup, depth=depth) for a in schemes]
    base_vb = rows[0]["vbytes"]
    for r in rows:
        r["size_ratio"] = r["vbytes"] / base_vb
        r["fee_sat"] = r["vbytes"] * fee_rate
        r["tx_per_block"] = BLOCK_WEIGHT // int(round(r["vbytes"] * 4))
    return {
        "fee_rate_sat_vb": fee_rate,
        "runs": runs,
        "warmup": warmup,
        "merkle_depth": depth,
        "schemes": rows,
        "mldsa44_layouts": layout_rows(msg),
    }


def print_report(result: dict) -> None:
    fee_rate = result["fee_rate_sat_vb"]
    rows = result["schemes"]
    hdr = (
        f"{'scheme':<18}{'pubkey B':>9}{'sig B':>8}{'sign ms':>10}{'verify ms':>11}"
        f"{'tx vB':>8}{'x size':>7}{'fee sat':>9}{'tx/block':>9}  note"
    )
    print(hdr)
    print("-" * len(hdr))
    for r in rows:
        note = "exceeds 520 B element limit" if r["exceeds_520"] else ""
        print(
            f"{r['name']:<18}{r['pk']:>9}{r['sig']:>8}{r['sign_ms']:>10.3f}{r['verify_ms']:>11.3f}"
            f"{r['vbytes']:>8.0f}{r['size_ratio']:>7.1f}{r['fee_sat']:>9.0f}"
            f"{r['tx_per_block']:>9}  {note}"
        )
    print(
        f"\nMedian of {result['runs']} runs (after {result['warmup']} warm-up), "
        f"Merkle depth {result['merkle_depth']}. Fee at {fee_rate} sat/vB."
    )

    print("\nP2MR ML-DSA-44 spend layouts (1-in / 2-out):")
    lhdr = f"{'layout':<52}{'items':>6}{'wit B':>8}{'weight':>8}{'vB':>8}{'tx/blk':>8}"
    print(lhdr)
    print("-" * len(lhdr))
    for l in result["mldsa44_layouts"]:
        print(
            f"{l['layout']:<52}{l['witness_items']:>6}{l['witness_bytes']:>8}"
            f"{l['weight_wu']:>8}{l['vbytes']:>8.1f}{l['tx_per_block']:>8}"
        )


def write_csv(rows: list[dict], target: str) -> None:
    fields = ["name", "pk", "sig", "sign_ms", "sign_iqr_ms", "verify_ms", "verify_iqr_ms",
              "witness_bytes", "vbytes", "size_ratio", "fee_sat", "tx_per_block", "exceeds_520"]
    out = sys.stdout if target == "-" else open(target, "w", newline="")
    try:
        w = csv.DictWriter(out, fieldnames=fields)
        w.writeheader()
        for r in rows:
            w.writerow({k: r[k] for k in fields})
    finally:
        if target != "-":
            out.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark Bitcoin Schnorr vs NIST PQ signatures.")
    parser.add_argument("--fee-rate", type=int, default=DEFAULT_FEE_RATE, help="Fee rate in sat/vB (default: 10)")
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS, help="Measured runs per scheme (default: 50)")
    parser.add_argument("--warmup", type=int, default=DEFAULT_WARMUP, help="Warm-up runs per scheme (default: 5)")
    parser.add_argument("--depth", type=int, default=0, help="P2MR Merkle depth for main table (default: 0)")
    parser.add_argument("--json", metavar="PATH", help="Write JSON results to PATH (or '-' for stdout)")
    parser.add_argument("--csv", metavar="PATH", help="Write scheme CSV to PATH (or '-' for stdout)")
    args = parser.parse_args()

    result = run_benchmark(fee_rate=args.fee_rate, runs=args.runs, warmup=args.warmup, depth=args.depth)
    if args.json == "-":
        print(json.dumps(result, indent=2))
        return
    if args.csv == "-":
        write_csv(result["schemes"], "-")
        return

    print_report(result)
    if args.json:
        with open(args.json, "w") as f:
            json.dump(result, f, indent=2)
            f.write("\n")
        print(f"\nWrote JSON to {args.json}", file=sys.stderr)
    if args.csv:
        write_csv(result["schemes"], args.csv)
        print(f"Wrote CSV to {args.csv}", file=sys.stderr)


if __name__ == "__main__":
    main()
