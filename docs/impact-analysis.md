# Impact Analysis: BIP-360 (P2MR) with ML-DSA-44 on Bitcoin

**Yahya Saqban, Hayula Labs** · December 2026 · v3

This analysis sets out the engineering, economic and social trade-offs of
deploying Pay to Merkle Root (P2MR, BIP-360) outputs together with the
post-quantum signature check `OP_CHECKSIG_MLDSA` (FIPS 204 ML-DSA-44). The
numbers come from the measurements in *Post-Quantum Bitcoin: P2MR with
ML-DSA-44, Measured* (Saqban, 2026). Where a point is an expectation rather
than a measurement, it says so.

---

## 1. Advantages

### A. Cryptography and protocol security

* **No key exposed at rest.** P2MR has no key path: the output commits only to
  the Merkle root of a script tree, so no public key is visible until a leaf is
  spent. Coins in P2MR outputs are safe at rest from Shor's algorithm, and
  script trees keep Taproot's MAST flexibility.
* **Spends that a quantum attacker cannot race.** When a coin is spent through
  an ML-DSA-44 leaf, the revealed key and signature give a quantum attacker
  nothing to forge with, so the window between broadcast and confirmation is no
  longer a risk. This holds only when every leaf of the tree is post-quantum: a
  P2MR output that also has a Schnorr leaf is exposed once that key is seen.
* **A standardized, middle-ground scheme.** ML-DSA-44 is a NIST standard
  (FIPS 204). It is simpler to implement in constant time than Falcon, whose
  signing needs floating-point Gaussian sampling. Its lattice assumptions are
  newer than those of hash-based SLH-DSA, which remains the most conservative
  option, but at 2 to 4 times ML-DSA's size.
* **Domain separation.** The BIP-342 signature message uses
  `key_version = 0x02`, so an ML-DSA signature can never be replayed as a
  Schnorr (`0x00`) or ANYPREVOUT (`0x01`) signature, or the reverse.
* **Cryptographic agility.** One P2MR tree can hold leaves for several schemes,
  for example an ML-DSA-44 primary leaf with an SLH-DSA backup, hedging against
  a break of any single assumption.

### B. Validation cost and node operations

* **No increase in the worst-case validation cost, with native code.** The worst-case block for
  validation is today set by Schnorr checks, and adding ML-DSA does not change
  that: an attacker can still fill a block with Schnorr checks. What the
  measurements show is that ML-DSA does not raise the worst case when native
  code is used. At a
  validation weight of 100 per check, a block-filling input of ML-DSA-44 checks
  validates in **0.38–0.39×** the time of the Schnorr worst case on an Apple
  M4 and **0.44–0.46×** on an x86 Xeon with mldsa-native's native backends
  (NEON on ARM, AVX2 on x86). With portable C it is 0.92–0.95× on the M4 and
  0.96–1.11× on the Xeon, that is, at or slightly above today's worst case
  on x86.
* **Implementation chosen at runtime.** The node detects AVX2 on x86 (the same
  checks Bitcoin Core makes for SHA-256) and falls back to portable C on CPUs
  without it. The fallback is tested under emulation and passes every vector.
* **A soft fork.** Non-upgraded nodes keep validating the chain. Proof of work,
  mining hardware and existing output types are unchanged.

### C. Migration capacity

* **Block space is not the bottleneck.** Moving every exposed output worth at
  least 1,000 sat (7.1M outputs) into P2MR takes about **7 days** at half of
  block space, with five coins per transaction. All 54.9M exposed outputs take
  54 days; the whole UTXO set 224 days.

---

## 2. Costs

* **Larger transactions.**
  * A one-input, two-output payment grows from **154 vB** with Schnorr to
    **1,074 vB** with ML-DSA-44 (**7.0×**). Compared like for like, a
    one-input, one-output P2MR ML-DSA spend is 1,039 vB.
  * If every payment used ML-DSA-44, a block would hold about **931** payments
    instead of about **6,493**.
  * Users pay for those bytes: about 7× the fee per payment at a given fee rate.
    Miners collect it, which is the same cost seen from the other side.
* **More data to store and relay.** 1,312-byte keys and 2,420-byte signatures
  enlarge witness data, raising bandwidth, archival storage and initial block
  download time in proportion to their use. (Not measured; it follows from the
  sizes.)
* **Less privacy and no key aggregation.** Without Taproot's key path, every
  P2MR spend reveals a leaf script and a control block of 1 + 32m bytes, and
  MuSig2-style aggregation of keys into a hidden key-path spend is not
  available.
* **The 520-byte stack element limit.** ML-DSA-44 keys and signatures do not fit
  tapscript's 520-byte elements, which forces a choice:
  * **Option A (leaf version `0xc2`)** raises the element limit to 4,000 bytes.
    Simple, but worst-case stack memory per script rises from about 520 kB to
    4 MB, and every other opcode sees larger inputs under that leaf.
  * **Option B (`OP_CHECKSIG_MLDSA_CHUNKED`, `0xc5`)** keeps the 520-byte limit
    by taking keys and signatures in 520-byte chunks, for **+5 vB** per spend.
    Scripts are harder to write, and relay policy must raise tapscript's
    80-byte standardness limit on witness items for P2MR spends.

---

## 3. Open problems

### A. Hardware and infrastructure

* **Hardware wallets (expected, not measured).** A key and signature total
  3,732 bytes, which is likely to strain devices with little RAM and slow
  air-gapped transports such as QR codes and NFC. Some users may need new
  devices.
* **Nodes without native code.** On x86 CPUs without AVX2 (every 64-bit ARM CPU
  has NEON), the portable C fallback runs at or slightly above today's worst
  case: 0.96–1.11× measured with a portable-only build on the Xeon, so up to
  11% slower than the Schnorr worst case. Older CPUs were not measured. If consensus should not depend on the native assembly, the weight
  would rise to about **120** to restore a margin.
* **Internal-key assumptions in tapscript code.** P2MR has no internal key, but
  tapscript code in Bitcoin Core and Inquisition asserts that one exists on
  some paths (`OP_INTERNALKEY`, the 1-byte BIP-118 key form). A direct port can
  crash a node there; the prototype makes those paths fail script execution
  cleanly.

### B. Economics and governance

* **The early P2PK coins (1.70M BTC).** 34,092 P2PK outputs from 2009–2010 hold
  1.70M BTC with their public keys in plain view, many probably with lost keys.
  Leaving them lets the first capable attacker take them; freezing them by
  consensus breaks the rule that valid coins stay spendable. No amount of
  block space resolves this.
* **Dust.** 87% of exposed outputs (47.8M) hold under 1,000 sat, 240 BTC in
  total, less in aggregate than moving them would cost at 10 sat/vB. Most will
  stay where they are.
* **Fee pressure.** The migration estimates assume a flat 10 sat/vB. A rushed
  migration would push fees far higher.
* **Social consensus.** The measurements address block space and validation
  cost, within their limits (one UTXO snapshot, two machines, a block-space-only
  migration model). What remains is agreement: activation, the default
  post-quantum scheme (ML-DSA, Falcon or SLH-DSA), option A or B, and the
  validation weight.

### C. Specification status

* **Depth-zero trees.** BIP-360 0.12.0 made single-leaf trees anyone-can-spend;
  0.13.0 (proposed in bitcoin/bips#2388) restores script execution. The
  prototype passes all 23 of 0.13.0's spending vectors, and putting the 0.12
  rule back makes exactly one fail. Under 0.13.0 a single ML-DSA-44 leaf, the
  natural shape for a single-key wallet, is an ordinary spend.

---

## 4. Summary

| Dimension | Gain | Cost or open problem |
| :--- | :--- | :--- |
| **Quantum security** | Migrated coins in all-post-quantum trees are safe at rest and while spending | Does not protect the 1.70M BTC in early P2PK outputs; trees with Schnorr leaves stay exposed |
| **Validation cost** | Native code keeps the worst case well below today's: 0.38–0.39× (M4), 0.44–0.46× (Xeon) | Portable C on x86 is at or slightly above today's (0.96–1.11×); weight 120 if native code cannot be assumed |
| **Size and fees** | Exposed coins worth moving can migrate in about 7 days | Payments 7.0× larger (1,074 vs 154 vB); about 931 per block if all used ML-DSA |
| **Privacy and scripting** | MAST flexibility; multi-scheme backup leaves | No key-path hiding or MuSig2 aggregation |
| **Wallets and deployment** | Soft fork; standardized scheme; runtime CPU selection | Larger payloads for hardware wallets (expected); option A or B still to decide |

Source: *Post-Quantum Bitcoin: P2MR with ML-DSA-44, Measured*, Yahya Saqban,
Hayula Labs, December 2026. Code and data: https://gitlab.com/yahyasaqban/btc-pq-lab
