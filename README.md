# btc-pq-lab

Measurements of what post-quantum signatures would cost Bitcoin, a mainnet
scan of which coins expose public keys, and tools for a BIP-360 (Pay to Merkle
Root) + ML-DSA prototype on Bitcoin Inquisition.

| Script | What it does |
| --- | --- |
| `bench.py` | Key/signature sizes, sign/verify speed, payment size and fee for Schnorr vs ML-DSA, Falcon and SLH-DSA |
| `migration.py` | Days and fees to move coins to quantum-resistant outputs, by share of block space |
| `p2mr_toy.py` | Toy P2MR address with an ML-DSA leaf and an SLH-DSA backup leaf; spends and tamper tests |
| `p2mr_tx.py` | The same spend as a serialized segwit transaction with a BIP-341 script-path sighash |
| `exposed_utxos.py` | Counts UTXOs with a visible public key (P2PK, P2TR, bare multisig) in a `dumptxoutset` snapshot, by type and value |
| `p2mr_regtest.py` | End-to-end ML-DSA P2MR spend against the Inquisition prototype on regtest |
| `make_mldsa_spend_vectors.py` | Writes `vectors/p2mr_mldsa_spend.json`: valid and invalid `OP_CHECKSIG_MLDSA` spends |
| `check_bip360_vectors.py` | Checks the toy P2MR code against the official BIP-360 vectors in `vectors/` |

## Results

- `results/exposed_utxos.txt`: mainnet scan at block 978,844. 54.9M of 162.0M UTXOs (33.9%) expose a
  public key, holding 1.91M BTC; 87% of those UTXOs hold under 1,000 sat.
- `docs/BIN-draft-p2mr-mldsa.md`: draft binana entry for the prototype (sent to the binana maintainer as BIN-2026-0004; see gitlab.com/yahyasaqban/binana).
- `docs/size-limit-alternatives.md`: options for fitting ML-DSA into tapscript's 520-byte element limit.
- `docs/worst-case-validation.md`: worst-case block validation time with ML-DSA-44 vs Schnorr (validation weight 100 keeps it below today's worst case).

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

- `p2mr_toy.py` and `p2mr_tx.py` use placeholder opcodes; `p2mr_regtest.py` and the spend vectors match the
  Inquisition prototype (leaf version 0xc2, `OP_CHECKSIG_MLDSA` = 0xc4).
- Payment sizes use today's witness discount and no signature aggregation.
- `exposed_utxos.py` sees only output types; reused hidden-key addresses need spending history.

Not for real funds.
