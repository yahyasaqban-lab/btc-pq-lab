# Review: QuBit soft fork drafts (cryptoquick/bips#52)

Yahya Saqban, Hayula Labs · 2026-12-06 · read at branch `qubit`, commit `a9289b12`

Drafts read in full: QuBit, Protocol Federalism, MASS and MerkleScript. Read in part: Reduced
Data Permanent Soft Fork (RDPS: specification and rationale), CTV HASH160 / ExtraData and
BitBlend (abstract and specification). Numbers are ours where marked "measured"; otherwise
they are estimates and say so.

## Summary

The post-quantum core (P2MR, a 0xc2 leaf with ML-DSA, a CSFS that accepts PQ keys) matches
what my prototype implements and measures, and I'd like to help build it. Six problems
should be fixed before the bundle goes further. Ranked: 1 and 2 are blocking; 3 is a
consistency fix; 4 to 6 should be fixed before the drafts are final.

1. **RDPS grandfathering protects existing coins but not new ones** (blocking). Rule 2's
   32-byte cap makes ordinary signatures invalid, so a P2WPKH output created after
   activation cannot be spent.
2. **Under Protocol Federalism a node's activation decision is not enforced by consensus**
   (blocking),
   so nodes can disagree about which blocks are valid and the network can split.
3. **Two different BIP-360 "0.13.0"s.** #52 labels its BIP-360 edit 0.13.0 but keeps
   depth-zero auto-success; #2388's 0.13.0 restores script execution at depth zero.
4. **MerkleScript sets a weight of 50 for every MASS type** (line 209). By our measurements
   that doubles the ML-DSA-44 worst case, and allows 14-17× today's worst case with
   SLH-DSA-128s and 9-10× with SLH-DSA-256s when RDPS is off.
5. **MASS has encoding bugs**: hybrid type values collide with single types, the drafts
   disagree on how unknown types are handled, and signatures can be re-split, so the witness
   is malleable.
6. **CSFS with post-quantum keys needs a signature context.** Without a FIPS 204 context
   string, a CSFS signature can be reused as a transaction signature. I've implemented the
   fix in my prototype (section 6).

## 1. RDPS: grandfathering covers existing coins, not new ones (blocking)

The draft has thought about unspendability. Line 55: "Inputs spending UTXOs that were created
before the activation height are exempt from the seven rules above. This grandfathering
ensures that no existing coins can be frozen or rendered unspendable by this soft fork."
Line 175: "Coins that already exist must remain spendable as they were, or this fork
confiscates."

That covers coins that exist at activation. It does not cover coins created afterwards,
including by today's wallets: a P2WPKH output created at block N+1 cannot be spent at N+2.

Rule 2 (line 46): "OP_PUSHDATA* payloads and script argument witness items exceeding 32 bytes
are invalid". The exclusions cover witness scripts, control blocks, annexes and Taproot
key-path signatures, but not signatures or public keys passed as script arguments. The exclusions cover witness scripts, control blocks, annexes and Taproot
key-path signatures, but not signatures or public keys passed as script arguments. That
means:

- **P2WPKH:** the witness is a 71–72-byte ECDSA signature and a 33-byte public key, both over
  32 bytes. **Every P2WPKH output created after activation becomes unspendable.** The same
  applies to P2WSH multisig.
- **P2TR script path and P2MR leaf 0xc0:** a 64-byte Schnorr signature passed to
  `OP_CHECKSIG` exceeds the cap, so tapscript signature checks on new outputs fail. Only
  Taproot key-path spends and MASS reconstruction at 0xc2 survive.
- **P2PKH and P2SH:** line 83 says "The BIP16 redeemScript push in scriptSig is an
  OP_PUSHDATA* payload. It is not exempt." A redeemScript of 33 to 75 bytes is pushed with a
  direct push, so the draft counts direct pushes as OP_PUSHDATA* payloads. The 72-byte
  signature and 33-byte key of a P2PKH spend are therefore invalid too.

The draft says funds are at risk only in "narrow pre-signed, NUMS-locked, deep-leaf or
`OP_IF` constructions". As written, any wallet that keeps sending to P2WPKH after activation
loses access to those funds.

The choice of 32 is deliberate. Line 137: BIP 110's 256 bytes was "enough to keep typical
cryptographic material", and 32 is "the size of a SHA-256 digest, a secp256k1 x-only public
key, and the MerkleScript reconstruction chunk". That suits MASS keys and signatures, which are
reconstructed from chunks. ECDSA signatures and keys are over 32 bytes and are not
reconstructed, and line 137 does not address them.

**The fix is not a general exemption for signatures and keys.** Those are the largest
script arguments, so exempting them wholesale reopens what rule 2 is meant to close. Two
honest options:

- a narrow exemption: only elements consumed by a signature opcode, in defined spending
  paths (v0 witness programs, tapscript `OP_CHECKSIG` operands), at the standard sizes (DER
  ECDSA up to 73 bytes, 33-byte compressed keys, 64- or 65-byte Schnorr signatures);
- or accept the cost in the text: new P2WPKH, P2PKH and tapscript-signature outputs are
  unspendable, and wallets must move to Taproot key path or MASS at activation.

Even the narrow exemption leaves some room to embed data in key fields that are never
checked, such as unused keys in bare multisig. Its size is for RDPS to decide.

Two more effects on post-quantum migration:

- **Anti-PBA rule (not grandfathered):** at most two legacy-accounted inputs per transaction.
  That covers P2PKH, P2SH, P2PK and bare multisig, about 57M UTXOs in our scan at block
  978,844, including the 34,092 early P2PK outputs holding 1.70M BTC. Capping batches at 2
  instead of 5 adds about 16 vB per migrated legacy coin (our migration model). The cost is
  modest, but it lands on exactly the coins that most need to move.
- **Rule 7 (executing `OP_IF` invalid):** this forbids conditional scripts in every new
  tapscript and P2MR leaf, which existing protocols and miniscript output rely on.

## 2. Protocol Federalism: a node's activation decision is not enforced by consensus (blocking)

Each node chooses per feature between Threshold, Canary or Rejected activation, and chooses
its own threshold (`-pfAT`). Nothing makes nodes agree on when a rule starts to apply. The
usual reply is that restrictions are always safe to enforce early, but that holds only for
the node's own transactions, not for which chain it follows. The draft argues that nodes stay on one chain "as long as the
activated rules are restrictions". That only protects nodes that enforce *fewer* rules. A
node enforcing a rule that the hash-power majority does not enforce leaves the majority
chain permanently the first time a block breaks that rule. Examples:

- **Different thresholds:** a node with `-pfAT=60` locks in earlier than one at 80. A miner
  who is not yet enforcing mines a transaction that breaks the rule, and the 60% node splits
  off.
- **Canary activation:** whoever solves the secp160k1 discrete log, about 80-bit security, so
  a large classical effort rather than necessarily a quantum computer, decides when Canary
  nodes start enforcing. Lock-in also flips with reorgs at depth 100.
- **Exchanges and merchants on different settings** see different chain tips. That is the
  setting for double spends.

Additional issues:

- **Version bits:** eight BIP 8 bits held open until 2140 tie up the version-bits space for
  more than a century.
- **BitBlend:** the bundle includes a hard fork (BitBlend's header says "Consensus (hard
  fork)"), while the "pure restriction" argument assumes soft forks only.
- **Bundled controversy:** drivechains (BIP 300/301) and permanent data restrictions are
  among the most contested proposals of recent years. Putting them in one package makes the
  post-quantum parts as hard to activate as the most contested part.

**Suggestion:** activate the post-quantum suite on its own, with one set of deployment
parameters that every node shares. Leave configurability to relay policy.

## 3. Depth zero: two BIP-360 versions both called 0.13.0 (consistency)

The PR's own `bip-0360.mediawiki` is labelled Version 0.13.0. Its changelog entry is about the
MerkleScript leaf table, and it keeps depth zero anyone-can-spend (line 245: "script
execution is skipped and validation automatically succeeds"). QuBit, MASS, MerkleScript and
RDPS assume the same. #2388, which Hunter ACKed, also calls itself 0.13.0 but restores script
execution at depth zero. I tested #2388: all 23 of its spending vectors pass, and putting the
0.12 rule back makes exactly one fail. So two different texts carry the same version number.
#52 should rebase onto #2388 and take the next version number. Then:

- MASS no longer needs its "depth at least 1" requirement;
- a single-leaf ML-DSA output becomes possible;
- MerkleScript's witness-field steps lose the `m = 0` succeed line.

## 4. Validation weight for post-quantum types: what 50 costs (before final)

**Proposal:** weight 100 for ML-DSA-44, and measured values for the other MASS types.

#52 states the weight outright. MerkleScript line 209: "Executing a signature opcode with a
non-empty reconstructed signature still decrements the BIP 342 sigops budget by 50". That is
the same 50 for every MASS type, post-quantum or not. Below is what that choice costs, against
100, the weight my prototype uses. The worst-case
input checks one key and signature repeatedly, and its witness pays for each check. At a
given weight, the number of checks per block is the same whatever the scheme, so the scheme's
verification time sets the worst case.

- **ML-DSA-44 at weight 50 (measured):** about 79,800 checks per block, twice as many as at
  100.

  | Machine | Native code | Portable C |
  | --- | --- | --- |
  | Apple M4 | 0.77× today's worst case | 1.85–1.90× |
  | x86 Xeon | 0.87–0.91× | 1.92–2.22× |

  Without native code, the worst case doubles. At 100, the same builds give 0.38–0.46×
  (native) and 0.92–1.11× (portable).

  Measurement conditions: Bitcoin Inquisition 29.x, unit test
  `p2mr_worst_case_block_validation`, `-O2` builds. Native means mldsa-native v2.1.0 with
  NEON or AVX2 assembly (`WITH_MLDSA_NATIVE=ON`); portable means the same library in C
  only. Apple M4 locally; Intel Xeon Platinum 8581C on a 2-vCPU GitLab runner. Ratios come
  from Schnorr and ML-DSA timed in the same binary.
- **The other MASS types (measured 2026-12-07; details in `docs/mass-weights.md`).**
  Verification is measured next to Schnorr on both machines, using liboqs 0.16 for the types
  the node doesn't implement. The block figures are derived, with the model checked against
  script-level ML-DSA-44 runs to within 6%. Worst-case block vs today's, RDPS off:

  | Type | Weight 50 | Weight 100 |
  | --- | --- | --- |
  | ML-DSA-87 (liboqs) | 1.2-1.3× (x86 AVX2), 4.5-4.6× (M4) | 0.6× (x86), 2.3× (M4) |
  | SLH-DSA-SHA2-128s | **14-17×** | **7-9×** |
  | SLH-DSA-SHA2-256s | **9-10×** | **9-10×** (limited by script bytes, not weight) |

  - With RDPS on, every type stays under today's worst case (at most 0.91×), because copying
    32-byte chunks costs so many script bytes. Federalism lets a node run the PQ suite with
    RDPS off, so the weights have to hold without it.
- **Suggestion:** set a weight per MASS type from measurements:
  - 100 for ML-DSA-44;
  - about 90-135 for ML-DSA-87, pending a native measurement;
  - several hundred for SLH-DSA-128s (equal worst case at about 710-880);
  - for SLH-DSA-256s, about 1,600-1,850, or a cap on checks per input. At any weight up to
    179 its limit is script bytes, not weight.

## 5. MASS encoding (before final)

- **Hybrid type values collide with single types.**
  - Values 0x00–0x06 are single algorithms; anything else is a bitfield over identifiers 0–6
    (line 82).
  - So the hybrids {0,1} = 0x03, {0,2} = 0x05 and {1,2} = 0x06 cannot be expressed: those
    values already mean ML-DSA-44, SLH-DSA-128s and SLH-DSA-256s. These involve only the
    canary and K-521; Schnorr + ML-DSA-44 (0x09) is unaffected.
  - Single-bit values above 0x06 are second encodings: 0x08 (bit 3 alone) also means
    ML-DSA-44 alone, and 0x10 (bit 4) ML-DSA-87.
  - A separate hybrid flag bit, or a list of types, would remove the ambiguity.
- **Unknown types are handled two ways.**
  - MerkleScript: an unknown type "succeeds without checking a cryptographic signature", as a
    soft-fork hook.
  - MASS, Backward Compatibility: "Unknown type integers … are invalid on upgraded nodes".
  - MASS, hybrid section: bits 7 and above are "invalid".
  - These need to agree. For later soft forks, succeed-and-discourage is the usual rule.
- **Witness malleability from reconstruction.**
  - Pushes are concatenated "until the length defined for the selected type is reached. The
    last push may be shorter than the others" (MerkleScript line 166). Nothing fixes the
    chunk size, so 16-byte chunks work as well as 32.
  - A relayer can therefore re-split a signature, changing the wtxid and the transaction
    weight.
  - Requiring every chunk but the last to be full, as in my prototype's `OP_CHECKSIG_MLDSA_CHUNKED`,
    makes the encoding unique, and the canonical split is also the smallest, so it adds no
    bytes.
- **Stack limit.** Under RDPS, with the 1-byte type prefix, an SLH-DSA-SHA2-256s signature
  is 932 pushes and its key 3, against a 1,000-element stack limit. Alone it fits. In a
  hybrid with Schnorr it still fits. In a hybrid with any post-quantum type it does not:
  ML-DSA-44 adds 118 elements, SLH-DSA-128s 248, ML-DSA-87 227.

## 6. CSFS with post-quantum keys (PQ_CSFS, before final)

MerkleScript overloads `OP_CHECKSIGFROMSTACK` (0xcc) for MASS types, dispatching on the
CompactSize type prefix (0x03 for ML-DSA-44). I've implemented the ML-DSA-44 case on my
prototype, described in `docs/pq-csfs.md`. The prototype dispatches on key length; ported to
#52 it would carry the 0x03 prefix, with the same verification rule and context. The
block-level worst case should be re-measured with #52's encoding. One recommendation for the MASS
draft comes from it: give ML-DSA signatures a **FIPS 204 context string**, with distinct
values for CHECKSIG and CSFS (I use `bitcoin/csfs` for CSFS). MASS fixes an empty context for
SLH-DSA (line 146) but specifies none for ML-DSA (line 137), and libbitcoinpqc hard-codes
the empty context for ML-DSA (`ml_dsa_44_sign` passes the prefix {0, 0}; commit 616eb29).
MASS also does not say what message ML-DSA signs for CHECKSIG. Without a distinct context, and
when the same key is used for both, an ML-DSA signature over 32 bytes that happen to equal a
transaction's sighash would also authorize that transaction. The prototype tests that the two
kinds of signature cannot be swapped. A second finding: ML-DSA hashes the whole message on every check. With
4,000-byte messages, a worst-case CSFS block on portable C reaches 1.05× today's worst case on
the M4 and 1.24–1.27× on the x86 Xeon. In #52 the inherited 520-byte element limit already
bounds the message (32 bytes under RDPS), which removes most of the length effect. Even with
short messages, though, portable C on x86 is 1.08–1.10× at weight 100, the same as
CHECKSIG, so weight 100 is break-even only with native code or on the M4. At #52's weight of
50 it would be about twice that.

## Where I can help

- PQ_CSFS for the PQ suite, already implemented on my prototype.
- Worst-case validation benchmarks per MASS type, to set weights from data.
- Checking the BIP-360 parts against my implementation and test vectors.
- A canonical chunk encoding for MASS reconstruction.
