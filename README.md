# btc-pq-lab

Measurements of what post-quantum signatures would cost Bitcoin, and a toy
model of BIP-360 (Pay to Merkle Root).

| Script | What it does |
| --- | --- |
| `bench.py` | Key/signature sizes, sign/verify speed, payment size and fee for Schnorr vs ML-DSA, Falcon and SLH-DSA |
| `migration.py` | Days and fees to move coins to quantum-resistant outputs, by share of block space |
| `p2mr_toy.py` | Toy P2MR address with an ML-DSA leaf and an SLH-DSA backup leaf; spends and tamper tests |
| `p2mr_tx.py` | The same spend as a serialized segwit transaction with a BIP-341 script-path sighash |
| `exposed_utxos.py` | Counts UTXOs with a visible public key (P2PK, P2TR, bare multisig) in a `dumptxoutset` snapshot |

## Setup

```bash
brew install liboqs
export OQS_INSTALL_PATH=/opt/homebrew/opt/liboqs
uv sync
uv run python bench.py
```

For `exposed_utxos.py`, a synced Bitcoin Core 28+ node (pruned is fine):

```bash
bitcoin-cli dumptxoutset "$PWD/utxo.dat" latest
uv run python exposed_utxos.py utxo.dat
```

## Caveats

- The post-quantum opcodes in the P2MR toy are placeholders; no node accepts these transactions.
- Payment sizes use today's witness discount and no signature aggregation.
- UTXO counts in `migration.py` are assumptions until replaced by `exposed_utxos.py` output.
- `exposed_utxos.py` sees only output types; reused hidden-key addresses need spending history.

Not for real funds.
