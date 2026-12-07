# PQ_CSFS: OP_CHECKSIGFROMSTACK with ML-DSA-44 keys

Yahya Saqban, Hayula Labs · 2026-12-06 · prototype branch [`p2mr-pq-csfs`](https://gitlab.com/yahyasaqban/bitcoin-inquisition-p2mr/-/tree/p2mr-pq-csfs)
(Bitcoin Inquisition 29.x, on top of `p2mr-bip360-0.13`; commit `82561b6d`)

## What it is

This extends BIP 348 `OP_CHECKSIGFROMSTACK` (CSFS) with post-quantum keys. When the public
key is 1,312 bytes, CSFS verifies an ML-DSA-44 signature over the message on the stack instead
of a BIP-340 signature. It uses no new opcode, leaf version or deployment bit. BIP 348 already
treats keys of unknown length as an upgrade hook (BIP 348: "If the public key size is not zero
and not 32 bytes; the public key is of an unknown public key type"), and this is a use of
that hook.

**How this relates to #52 (QuBit).** Three of this prototype's parameters differ from #52:

| | This prototype | #52 (MerkleScript and MASS) |
| --- | --- | --- |
| How CSFS picks the scheme | Key length (1,312 bytes) | CompactSize type prefix, `0x03` for ML-DSA-44. MerkleScript line 158 rules out length dispatch. |
| Validation weight per check | 100 | BIP 342's 50 |
| Element size limit at leaf `0xc2` | 4,000 bytes (the prototype's own large-element leaf) | 520 bytes, or 32 under RDPS |

`OP_CHECKSIG_MLDSA` and `OP_CHECKSIG_MLDSA_CHUNKED` below are this prototype's opcodes, not
#52's. Ported to #52, the key and signature carry a `0x03` prefix. The verification rule,
context string and per-check cost carry over unchanged; the block-level worst case should be
re-measured with #52's encoding.

## Rules

- **Stack:** as BIP 348, `<sig> <msg> <pubkey>` (public key on top).
- **Where it applies:** a 1,312-byte `pubkey` while P2MR is active. The key exceeds 520
  bytes, so this is only reachable under P2MR leaf `0xc2`. Elsewhere, and before activation,
  a 1,312-byte key stays BIP 348's unknown key type.
- **Non-empty `sig`:**
  1. Subtract 100 from the BIP 342 validation weight budget, the same as this prototype's
     `OP_CHECKSIG_MLDSA`. This is 50 from BIP 348 plus 50 more. Fail if the budget goes
     negative.
  2. Fail unless `sig` is exactly 2,420 bytes. There is no hash-type byte, because the
     message comes from the stack.
  3. Fail unless pure ML-DSA-44 verification (FIPS 204 Algorithm 3) succeeds over `msg`, of
     any length the leaf allows (up to 4,000 bytes in this prototype's leaf `0xc2`), with context string `ctx = "bitcoin/csfs"` (12 ASCII bytes).
- **Empty `sig`:** pushes false, as BIP 348.

## Why a context string

This prototype's `OP_CHECKSIG_MLDSA` signs the 32-byte BIP-342 sighash with the empty context. If CSFS also
used the empty context, a signature someone produced for a protocol message whose 32 bytes
happened to equal a transaction's sighash would also authorize that transaction. FIPS 204's
context string separates the two at no cost. Unit test `p2mr_pq_csfs_domain_separation`
checks both directions:

- a CSFS signature over the sighash does not spend through `OP_CHECKSIG_MLDSA`;
- a transaction signature does not pass CSFS with the sighash as its message.

BIP 348 has the same issue for Schnorr and accepts it. That does not make it acceptable for
ML-DSA, which can avoid it for free.

**In #52:** MASS gives SLH-DSA an explicit empty context (line 146: "Pure mode with empty
context"). For ML-DSA it gives none: it says only that "Verification follows NIST FIPS 204"
(line 137). Both FIPS 204 and FIPS 205 define a context string. MASS should fix one for each
use, with distinct values for CHECKSIG and CSFS.

**Compatibility:** signers need FIPS 204 context support. liboqs has it
(`OQS_SIG_sign_with_ctx_str`), and so does mldsa-native. libbitcoinpqc would need to expose
it.

## Tests

All in `src/test/p2mr_tests.cpp`; all pass.

| Test | What it checks |
| --- | --- |
| `p2mr_pq_csfs` | Valid signatures over 0-byte, 32-byte and 3,000-byte messages. Fails on: wrong message, wrong key, signature without the CSFS context, 2,419- or 2,421-byte signature. An empty signature pushes false. Before CSFS activation the opcode is OP_SUCCESS. |
| `p2mr_pq_csfs_domain_separation` | Transaction signatures and CSFS signatures cannot be swapped, in either direction. |
| `p2mr_pq_csfs_validation_weight` | This prototype's weight rule: a witness pays for exactly floor((size + 50) / 100) CSFS checks; one more fails. It is not evidence about #52's weight. |
| `p2mr_pq_csfs_worst_case` | Disabled; a measurement, not a check. |

The existing `script_tests`, `transaction_tests`, `sighash_tests` and the `feature_taproot`
functional test still pass.

## Worst-case validation

The benchmark uses one block-filling input, as in `p2mr_worst_case_block_validation`, but
with `OP_3DUP OP_CHECKSIGFROMSTACK OP_VERIFY` repeated. ML-DSA hashes the whole message on
every check, so the message length matters. Results are against today's Schnorr worst case
(79,796 checks), timed in the same binary. Apple M4, at least three runs each. Native: `-O2`,
`WITH_MLDSA_NATIVE=ON`, mldsa-native v2.1.0 with NEON assembly. Portable: `-O2`,
`WITH_MLDSA_NATIVE=OFF`. Weight 100 per ML-DSA check. Messages over 520 bytes are possible
only because this prototype's leaf `0xc2` allows 4,000-byte elements.

| Message | Checks per block | Native (NEON) per check | Native vs today's | Portable C per check | Portable vs today's |
| --- | --- | --- | --- | --- | --- |
| 32 bytes | 39,900 | 11.4–11.6 µs | 0.38–0.39× | 27.8–29.9 µs | 0.91–0.97× |
| 1,000 bytes | 39,900 | 12.5–13.5 µs | 0.41–0.45× | 28.8–31.0 µs | 0.94–0.95× |
| 4,000 bytes (leaf maximum) | 39,900 | 15.4–15.6 µs | 0.51–0.53× | 32.0–34.3 µs | **1.05×** |
| Schnorr `OP_CHECKSIG` (today) | 79,796 | 14.7–16.4 µs | 1.00× | | |

With native code there is wide margin at every message length. With portable C, long
messages take the worst case slightly above today's (1.05× on the M4). The x86 Xeon was
already 0.96–1.11× for `OP_CHECKSIG_MLDSA` with portable C, so it would likely be worse there;
x86 has not been measured for CSFS yet. In this prototype, either of two fixes restores the
margin:

- cap the CSFS message at 520 bytes, which keeps portable C at or below 0.95× (measured at
  32 and 1,000 bytes);
- charge weight for message length, for example 1 unit per 64 bytes.

In #52, the inherited 520-byte element limit already bounds the message (32 bytes under
RDPS), so the first fix is built in. At #52's weight of 50, these per-check costs would give
about twice the worst-case figures above.

## Open questions

1. The exact context string, and whether libbitcoinpqc and MASS adopt one.
2. Capping the message at 520 bytes or charging weight for its length; with portable C, 4,000-byte messages reach 1.05× today's worst case.
3. Whether to support chunked keys and signatures under leaf `0xc0`, as
   `OP_CHECKSIG_MLDSA_CHUNKED` does.
4. Porting to #52's CompactSize type prefix (`0x03`), which MerkleScript requires.
