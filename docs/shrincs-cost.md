# SHRINCS validation cost under CHECKSIGMUX

Yahya Saqban, Hayula Labs · 2026-12-09 · benchmark `p2mr_tests/shrincs_cost_model` on branch
[`p2mr-pq-csfs`](https://gitlab.com/yahyasaqban/bitcoin-inquisition-p2mr/-/tree/p2mr-pq-csfs)
(commit `f7435315`; x86 results from GitLab pipeline #10)

## Question

The joint design ([Delving 3338](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338))
puts SHRINCS in script through CHECKSIGMUX, leaf version 0xc2
([pqc-workgroup/CHECKSIGMUX](https://github.com/pqc-workgroup/CHECKSIGMUX) at `b94dcc3`).

- CHECKSIGMUX keeps BIP 342's sigops budget: 50 plus the witness size.
- It leaves the cost of each check to the scheme's BIP. The SHRINCS spec
  ([shrincs-bip](https://github.com/SHRINCS/shrincs-bip) at `bb0ed46`) doesn't set one yet.

What cost keeps the worst-case block at or below today's, and how bad is the worst case at 50?

## Why signature reuse matters

- CHECKSIGMUX raises the stack element limit to 6,000 bytes, so a 5,777-byte stateless SHRINCS signature is one
  element.
- A spender can put one signature and key on the stack and run `OP_2DUP OP_CHECKSIGVERIFY` repeatedly. Each
  check costs 2 bytes of script.
- So the number of checks in a block is set only by the cost per check. At 50, that's about 79,800, the same
  as Schnorr today.
- SHRINCS.md argues that its signatures cost fewer compressions per byte than BIP 340 (0.483 against 1.98).
  That's true for a signature verified once. With reuse, the bytes are paid once and the verification many
  times, so the per-byte argument doesn't hold.

## Method

1. **Verification work** comes from the shrincs-bip parameter model (`impl/meta`), in SHA-256 compressions:

   | Signature | Min | Average | Max |
   | --- | --- | --- | --- |
   | Stateless (5,777 bytes) | 467 | 1,578 | 2,792 |
   | Stateful (548-4,619 bytes) | 255 | - | 509 |
   | SLH-DSA-SHA2-128s, for calibration | 638 | 2,193 | 3,893 |

2. **What an attacker can reach.**
   - The stateless cost depends on the WOTS chains in 5 layers, each a random-looking 128-bit digest. Per
     layer: mean 267 compressions, standard deviation 30, max 510.
   - One signature serves a whole block, so it pays to grind. The best of 2^20 candidates is about 1,930
     compressions; the best of 2^40 is about 2,080 (Gaussian tail estimate).
   - The 2,792 maximum needs all 5 layers at their worst at once, and isn't reachable. The table below uses
     **about 2,100** as the practical worst case, with 2,792 as the bound.
3. **Time per compression**, measured in the node's test binary.
   - Each tweakable hash is one compression on top of a precomputed PK.seed block, as in FIPS 205's SHA2
     instantiation.
   - It is timed with the node's `CSHA256`, both with SHA extensions (SHA-NI on x86) and with the portable C
     implementation.
4. **Time per check** = compressions × time per compression + script overhead. The overhead is Schnorr's
   time per check in a real worst-case block, minus its bare verification.
5. **Calibration.**
   - liboqs's SLH-DSA-SHA2-128s verification measured 525-530 µs.
   - The model predicts 482-489 µs with portable SHA-256, so it's within 9% (low). With SHA-NI it predicts
     147 µs, so liboqs doesn't use SHA extensions.
   - The figures below are the model's. Add up to about 9% for work outside compressions.

**Machine:** Intel Xeon Platinum 8581C, 2-vCPU GitLab shared runner. Three runs; ranges cover all three.
- Schnorr verification takes 32.9-34.3 µs, or 34.1-35.3 µs per check in script.
- One compression takes 0.067 µs with SHA-NI and 0.220-0.223 µs with portable C.
- So one Schnorr verification equals 491-512 compressions with SHA-NI, and 149-156 with portable C.
  SHRINCS.md's figure is 127, using libsecp256k1's SHA-256.

M4 runs were taken on a loaded machine on battery and aren't reported.

## Results (x86)

Worst-case block relative to today's, at sigops cost 50 per SHRINCS check:

| Signature | SHA-NI | Portable SHA-256 |
| --- | --- | --- |
| Stateless, average (1,578) | 3.0-3.1× | 9.9-10.3× |
| Stateless, ground worst case (about 2,100) | about 4.0-4.1× | about 13.1-13.7× |
| Stateless, bound (2,792) | 5.3-5.5× | 17.4-18.2× |
| Stateful, max (509) | 0.99-1.04× | 3.2-3.3× |

At cost 100 every figure halves.

Cost that would keep the worst-case block at today's level:

| Signature | SHA-NI | Portable SHA-256 |
| --- | --- | --- |
| Stateless, ground worst case | about 200-220 | about 660-740 |
| Stateless, bound | 266-274 (290-300 with calibration) | 870-912 (950-1,000 with calibration) |
| Stateful, max | about 50-55 | 160-166 |

Portable SHA-256 is the case to design for. Nodes without SHA extensions are common: Raspberry Pi 4's Cortex-A72
lacks the ARMv8 crypto extensions, and so do many older x86 CPUs.

## Recommendation: charge the signature's length

CHECKSIGMUX lets a scheme's cost be "a pure function of the signature_data, pubkey, and message". The simplest
safe choice is **cost = the signature's length in bytes** (at least 50).

- **Reuse buys nothing.** Every check of a signature costs at least as much budget as the signature's own
  witness bytes add.
- **The spec's per-byte argument then holds exactly.** At most 0.483 compressions per witness byte: about
  1.93 million compressions for a full block, or 0.43 s with portable SHA-256. Today's worst case is about
  2.8 s on the same machine (79,796 × 35 µs), so this is about 0.15×.
- **Honest spends are unaffected.** A single check of a 5,777-byte signature costs 5,777 budget, and its
  witness already brings 5,777 + 50. A 548-byte stateful signature costs 548 and brings 548 + 50.
- **It is a pure function of `signature_data`,** as CHECKSIGMUX requires, and needs no knowledge of SHRINCS
  internals.

A fixed cost would also work. Any constant of about 1,000 or more covers the stateless bound on portable
SHA-256. But a constant is either too low for stateless or needlessly high for stateful signatures. Charging the
length sizes the cost to the signature.

## Caveats

- SHRINCS has no C verifier yet; the time is modelled from compression counts. The model is checked only
  against SLH-DSA-SHA2-128s with portable SHA-256 (within 9%). With SHA-NI it is untested, because no
  SLH-DSA implementation at hand uses SHA extensions.
- The ground worst case is a Gaussian-tail estimate, not a search over real signatures.
- Signing and key-generation costs (millions of compressions) are the attacker's problem, not the
  verifier's, and are ignored.
- The x86 machine is a shared 2-vCPU cloud runner.
