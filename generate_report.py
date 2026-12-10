"""Generate a standalone visual HTML report with inline SVG charts.

Combines:
1. Signature & transaction vByte comparison (from results/bench.json or live defaults)
2. Worst-case block validation ratios vs today's Schnorr baseline
   (from docs/worst-case-validation.md, docs/pq-csfs.md, docs/mass-weights.md, docs/shrincs-cost.md)
3. Mainnet UTXO exposure by script type & value bucket (block 978,844)
4. Post-quantum migration timeline & fee-rate sensitivity (migration.py)

Zero external dependencies. Writes results/report.html by default.

Usage:
  uv run python generate_report.py
  uv run python generate_report.py --bench results/bench.json --out results/report.html
"""

from __future__ import annotations

import argparse
import html
import json
from pathlib import Path

from migration import DEFAULT_COUNTS, DEFAULT_EXPOSED_BUCKETS, compute_model

# Measured worst-case block validation ratios vs today's Schnorr worst case (1.00x = Schnorr weight 50)
# Sources: docs/worst-case-validation.md, docs/pq-csfs.md, docs/mass-weights.md, docs/shrincs-cost.md
WORST_CASE_ROWS = [
    ("Schnorr OP_CHECKSIG (baseline, w=50)", 1.00, 1.00, "#64748b", "Today's worst-case block"),
    ("ML-DSA-44 native (w=100)", 0.39, 0.45, "#059669", "NEON (M4) / AVX2 (Xeon)"),
    ("ML-DSA-44 portable C (w=100)", 0.95, 1.07, "#d97706", "Fallback without SIMD"),
    ("PQ_CSFS ML-DSA-44 native 4kB (w=100)", 0.53, 0.61, "#10b981", "Max leaf msg, ctx='bitcoin/csfs'"),
    ("PQ_CSFS ML-DSA-44 portable 4kB (w=100)", 1.05, 1.27, "#ea580c", "Portable C + 4,000 B msg hash"),
    ("MASS ML-DSA-87 liboqs (w=50, RDPS off)", 4.61, 1.26, "#dc2626", "bips#52 weight 50"),
    ("SHRINCS stateless ground (w=50, port. SHA256)", 13.7, 13.7, "#b91c1c", "Under CHECKSIGMUX w=50 (Xeon)"),
    ("SHRINCS cost=sig_len (port. SHA256)", 0.15, 0.15, "#0284c7", "Recommended: cost = len(sig)"),
    ("MASS SLH-DSA-128s liboqs (w=50, RDPS off)", 17.3, 15.2, "#991b1b", "bips#52 weight 50"),
]

# Fallback sizes if results/bench.json does not exist yet
FALLBACK_SCHEMES = [
    {"name": "Schnorr (today)", "pk": 32, "sig": 64, "vbytes": 154.0, "tx_per_block": 6493},
    {"name": "Falcon-512", "pk": 897, "sig": 656, "vbytes": 529.0, "tx_per_block": 1890},
    {"name": "Falcon-1024", "pk": 1793, "sig": 1271, "vbytes": 906.8, "tx_per_block": 1102},
    {"name": "ML-DSA-44", "pk": 1312, "sig": 2420, "vbytes": 1073.8, "tx_per_block": 931},
    {"name": "ML-DSA-65", "pk": 1952, "sig": 3309, "vbytes": 1456.0, "tx_per_block": 686},
    {"name": "ML-DSA-87", "pk": 2592, "sig": 4627, "vbytes": 1945.5, "tx_per_block": 514},
    {"name": "SLH-DSA-128S", "pk": 32, "sig": 7856, "vbytes": 2111.8, "tx_per_block": 473},
    {"name": "SLH-DSA-128F", "pk": 32, "sig": 17088, "vbytes": 4419.8, "tx_per_block": 226},
    {"name": "SLH-DSA-256S", "pk": 64, "sig": 29792, "vbytes": 7603.8, "tx_per_block": 131},
]


def _hbar_svg(
    items: list[tuple[str, float, str, str]],
    *,
    width: int = 780,
    label_w: int = 270,
    bar_h: int = 24,
    gap: int = 10,
    max_val: float | None = None,
    ref_line: tuple[float, str] | None = None,
    log_scale: bool = False,
) -> str:
    """Render a crisp horizontal bar chart as inline SVG."""
    import math

    right_pad = 120
    chart_w = width - label_w - right_pad
    top_pad = 24
    bottom_pad = 20
    height = top_pad + len(items) * (bar_h + gap) + bottom_pad

    vals = [v for _, v, _, _ in items]
    hi = max_val or max(vals) or 1.0

    def x_pos(v: float) -> float:
        if log_scale:
            lo_l = math.log10(0.1)
            hi_l = math.log10(max(hi, 1.0) * 1.15)
            clamped = max(v, 0.1)
            return chart_w * (math.log10(clamped) - lo_l) / (hi_l - lo_l)
        return chart_w * min(v / hi, 1.0)

    parts = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" '
        f'style="max-width:{width}px;font-family:ui-sans-serif,system-ui,sans-serif">'
    ]

    if ref_line is not None:
        rv, rlabel = ref_line
        rx = label_w + x_pos(rv)
        parts.append(
            f'<line x1="{rx:.1f}" y1="{top_pad - 8}" x2="{rx:.1f}" y2="{height - bottom_pad}" '
            f'stroke="#ef4444" stroke-width="1.5" stroke-dasharray="4 3"/>'
        )
        parts.append(
            f'<text x="{rx:.1f}" y="12" text-anchor="middle" font-size="11" fill="#ef4444" font-weight="600">'
            f'{html.escape(rlabel)}</text>'
        )

    for idx, (label, val, color, text_val) in enumerate(items):
        y = top_pad + idx * (bar_h + gap)
        bw = max(x_pos(val), 3.0)
        parts.append(
            f'<text x="{label_w - 10}" y="{y + bar_h * 0.68:.1f}" text-anchor="end" '
            f'font-size="12" fill="#e2e8f0">{html.escape(label)}</text>'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y}" width="{bw:.1f}" height="{bar_h}" rx="4" fill="{color}"/>'
        )
        parts.append(
            f'<text x="{label_w + bw + 8:.1f}" y="{y + bar_h * 0.68:.1f}" '
            f'font-size="12" fill="#cbd5e1" font-weight="500">{html.escape(text_val)}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def build_html(bench_data: dict | None = None) -> str:
    schemes = bench_data["schemes"] if bench_data else FALLBACK_SCHEMES
    mig = compute_model(DEFAULT_COUNTS, DEFAULT_EXPOSED_BUCKETS, fee_rate=10)

    # 1. Tx vBytes chart
    size_items = []
    for r in sorted(schemes, key=lambda x: x["vbytes"]):
        vb = r["vbytes"]
        color = "#64748b" if "Schnorr" in r["name"] else "#38bdf8" if "ML-DSA-44" == r["name"] else "#6366f1" if "ML-DSA" in r["name"] else "#14b8a6" if "Falcon" in r["name"] else "#f59e0b"
        size_items.append((r["name"], vb, color, f"{vb:,.0f} vB ({r['tx_per_block']:,} tx/blk)"))
    size_svg = _hbar_svg(size_items, label_w=160, max_val=max(r["vbytes"] for r in schemes))

    # 2. Worst-case block validation chart (x86 Xeon ratios, log scale to show 0.15x..15.2x cleanly)
    wc_items = [
        (label, x86, color, f"{x86:.2f}× Xeon (M4: {m4:.2f}×)")
        for label, m4, x86, color, _ in WORST_CASE_ROWS
    ]
    wc_svg = _hbar_svg(wc_items, label_w=290, max_val=18.0, ref_line=(1.0, "1.0× Schnorr baseline"), log_scale=True)

    # 3. Exposed UTXO distribution (block 978,844)
    bucket_names = ["<1k sat", "1k-10k", "10k-100k", "100k-1M", "1M-1 BTC", "1-100 BTC", ">=100 BTC"]
    ex_utxos_by_b = [
        sum(DEFAULT_EXPOSED_BUCKETS[t][i][0] for t in DEFAULT_EXPOSED_BUCKETS)
        for i in range(len(bucket_names))
    ]
    ex_btc_by_b = [
        sum(DEFAULT_EXPOSED_BUCKETS[t][i][1] for t in DEFAULT_EXPOSED_BUCKETS)
        for i in range(len(bucket_names))
    ]
    utxo_items = [
        (bucket_names[i], ex_utxos_by_b[i], "#f97316" if i == 0 else "#38bdf8",
         f"{ex_utxos_by_b[i] / 1e6:.2f}M UTXOs ({ex_btc_by_b[i]:,} BTC)")
        for i in range(len(bucket_names))
    ]
    utxo_svg = _hbar_svg(utxo_items, label_w=110, max_val=max(ex_utxos_by_b))

    btc_items = [
        (bucket_names[i], ex_btc_by_b[i], "#ef4444" if i == 5 else "#a855f7",
         f"{ex_btc_by_b[i]:,} BTC ({ex_utxos_by_b[i]:,} UTXOs)")
        for i in range(len(bucket_names))
    ]
    btc_svg = _hbar_svg(btc_items, label_w=110, max_val=max(ex_btc_by_b))

    # Sensitivity table HTML
    sens_rows = "\n".join(
        f"<tr><td>{s['fee_rate_sat_vb']} sat/vB</td>"
        f"<td>{s['min_move_cost_sat']:,} sat</td>"
        f"<td>&ge; {s['bucket_cutoff_sat']:,} sat</td>"
        f"<td>{s['economical_utxos']:,}</td>"
        f"<td>{s['economical_btc']:,.0f} BTC</td>"
        f"<td>{s['fees_btc']:,.0f} BTC</td>"
        f"<td>{s['days_at_50pct']:.1f} days</td></tr>"
        for s in mig["fee_sensitivity_5x_batched"]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>btc-pq-lab — Post-Quantum Bitcoin Measurements</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{
    margin: 0; padding: 2rem 1.25rem 4rem;
    background: #0b1120; color: #e2e8f0;
    font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
    line-height: 1.55;
  }}
  main {{ max-width: 960px; margin: 0 auto; }}
  h1 {{ font-size: 1.9rem; margin: 0 0 0.25rem; color: #f8fafc; }}
  h2 {{ font-size: 1.25rem; margin: 2.25rem 0 0.75rem; color: #f1f5f9; border-bottom: 1px solid #1e293b; padding-bottom: 0.4rem; }}
  p.sub {{ color: #94a3b8; margin-top: 0; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin: 1.5rem 0; }}
  .card {{ background: #111827; border: 1px solid #1e293b; border-radius: 10px; padding: 1rem 1.15rem; }}
  .card .k {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; }}
  .card .v {{ font-size: 1.55rem; font-weight: 700; color: #38bdf8; margin: 0.2rem 0; }}
  .card .d {{ font-size: 0.85rem; color: #cbd5e1; }}
  .panel {{ background: #111827; border: 1px solid #1e293b; border-radius: 10px; padding: 1.25rem; margin: 1rem 0; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ text-align: right; padding: 0.55rem 0.7rem; border-bottom: 1px solid #1e293b; }}
  th:first-child, td:first-child {{ text-align: left; }}
  th {{ color: #94a3b8; font-weight: 600; }}
  .note {{ font-size: 0.84rem; color: #94a3b8; margin-top: 0.6rem; }}
</style>
</head>
<body>
<main>
  <h1>btc-pq-lab: Post-Quantum Bitcoin Measurements</h1>
  <p class="sub">BIP-360 (P2MR 0.13.0) + ML-DSA-44 benchmarks, worst-case block validation, and mainnet UTXO exposure (block 978,844).</p>

  <div class="cards">
    <div class="card">
      <div class="k">ML-DSA-44 1-in / 2-out</div>
      <div class="v">1,074 vB</div>
      <div class="d">7.0&times; Taproot Schnorr (154 vB); 931 tx/block</div>
    </div>
    <div class="card">
      <div class="k">Worst-case block (w=100)</div>
      <div class="v">0.39&ndash;0.45&times;</div>
      <div class="d">Below today's Schnorr worst case with NEON/AVX2</div>
    </div>
    <div class="card">
      <div class="k">Exposed UTXOs (block 978,844)</div>
      <div class="v">54.9M / 1.91M BTC</div>
      <div class="d">87% hold &lt;1k sat; 1.70M BTC sit in 34k early P2PK outputs</div>
    </div>
    <div class="card">
      <div class="k">Option B Chunking Cost</div>
      <div class="v">+5 vB (+0.5%)</div>
      <div class="d">Keeps tapscript's 520-byte element limit intact</div>
    </div>
  </div>

  <h2>1. Transaction Size &amp; Block Throughput (1-in / 2-out P2MR)</h2>
  <div class="panel">
    {size_svg}
    <p class="note">Merkle depth 0 (BIP-360 0.13.0 single-leaf) using today's 4&times; witness discount and no signature aggregation. Option B (<code>OP_CHECKSIG_MLDSA_CHUNKED</code>) adds 21 witness bytes (+5 vB).</p>
  </div>

  <h2>2. Worst-Case Block Validation vs. Today's Schnorr Baseline (Log Scale)</h2>
  <div class="panel">
    {wc_svg}
    <p class="note">Single block-filling input (~3.99 MB witness, single-threaded). Sources: <code>docs/worst-case-validation.md</code>, <code>docs/pq-csfs.md</code>, <code>docs/mass-weights.md</code>, and <code>docs/shrincs-cost.md</code>. Values &le; 1.0&times; stay at or below today's worst-case block.</p>
  </div>

  <h2>3. Exposed UTXOs by Value Bucket (Mainnet Block 978,844)</h2>
  <div class="panel">
    <p style="margin-top:0;font-weight:600;color:#cbd5e1">UTXO count per value bucket (orange = uneconomical dust at 10 sat/vB)</p>
    {utxo_svg}
    <p style="margin:1.25rem 0 0.4rem;font-weight:600;color:#cbd5e1">Exposed BTC per value bucket (red = 1.70M BTC in early 1&ndash;100 BTC P2PK outputs)</p>
    {btc_svg}
  </div>

  <h2>4. Migration Fee-Rate Sensitivity &amp; Economic Dust Cutoff</h2>
  <div class="panel">
    <table>
      <thead>
        <tr>
          <th>Fee Rate</th>
          <th>Move Cost (5&times; batch)</th>
          <th>Cutoff Bucket</th>
          <th>Economical UTXOs</th>
          <th>Economical BTC</th>
          <th>Total Fees</th>
          <th>Days @ 50% Blocks</th>
        </tr>
      </thead>
      <tbody>
        {sens_rows}
      </tbody>
    </table>
    <p class="note">Computed by <code>migration.py</code> from block 978,844 UTXO counts. Reused hidden-key addresses (P2PKH/P2WPKH/P2SH/P2WSH) require spend history and are not included.</p>
  </div>
</main>
</body>
</html>
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate standalone HTML visual report for btc-pq-lab.")
    parser.add_argument("--bench", default="results/bench.json", help="Optional bench.py JSON file")
    parser.add_argument("--out", default="results/report.html", help="Output HTML path (default: results/report.html)")
    args = parser.parse_args()

    bench_data = None
    bench_path = Path(args.bench)
    if bench_path.exists():
        bench_data = json.loads(bench_path.read_text())

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(build_html(bench_data))
    print(f"Wrote visual report to {out_path}")


if __name__ == "__main__":
    main()
