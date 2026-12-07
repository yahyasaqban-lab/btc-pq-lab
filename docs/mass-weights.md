# Validation weight per MASS type (cryptoquick/bips#52)

Yahya Saqban, Hayula Labs · 2026-12-07 · benchmark `p2mr_tests/mass_type_worst_case` on branch
[`p2mr-pq-csfs`](https://gitlab.com/yahyasaqban/bitcoin-inquisition-p2mr/-/tree/p2mr-pq-csfs)
(commit `5514a124`; x86 runs in GitLab pipeline #9)

## Question

MerkleScript (line 209) charges every MASS signature check the BIP 342 weight of 50. How slow is
the slowest block an attacker can build for each post-quantum MASS type, at 50 and at 100, with
RDPS off and on? Today's worst case, a block of Schnorr checks at weight 50, is the yardstick
(1.0×).

## Method

1. **Measured in the node's test binary:**
   - bare verification time for each type next to the node's own Schnorr verification;
   - the script overhead per check (sighash, `OP_2DUP`, `OP_VERIFY`), as Schnorr's time per check
     in a real worst-case block minus its bare verification time;
   - the cost of copying one stack element, from a leaf of 200,000 `OP_16 OP_PICK OP_DROP`;
   - today's worst-case block itself: 79,796 Schnorr checks, executed as script.
2. **Derived:** checks per block and the block's time.
   - Densest input under #52 (MerkleScript lines 164-168): the signature and key stay on the stack
     as n chunks (520 bytes with RDPS off, 32 with it on, one CompactSize type byte included).
   - Each check copies them with n `<n-1> OP_PICK`s, which costs n × (bytes of the push + 1) + 2
     bytes of script and needs 2n stack elements (limit 1000).
   - Checks per block = floor(3,990,000 / max(weight, bytes per check)). When the copies don't
     fit the stack, each check carries a fresh signature and key instead.
   - Time per check = verification + script overhead + n × copy cost.
3. **Calibration.** For ML-DSA-44 the model's predicted time per check is within 6% of the
   script-level measurement in every run, on both machines and both builds (for example M4
   native 11.1-11.6 µs predicted, 11.3-11.7 µs measured; x86 portable 69.6-70.8 µs predicted,
   71.4-72.1 µs measured).

**Implementations.**

- ML-DSA-44 "node" is the prototype's mldsa-native v2.1.0: native (NEON on the M4, AVX2 on x86)
  or a portable-C-only build.
- The other types use liboqs 0.16.0, which implements them in pure mode with an empty context:
  - on the M4, the Homebrew build;
  - on x86, built from source in CI with its default options and only these four signature
    schemes.
- libbitcoinpqc (616eb29), which #52 cites for sizes, implements only Schnorr, ML-DSA-44 and
  SLH-DSA-SHA2-128s. It has no API for ML-DSA-87 or SLH-DSA-SHA2-256s.

**Machines.** Apple M4 (MacBook Air, macOS), and an Intel Xeon Platinum 8581C on a 2-vCPU
GitLab shared runner. Three runs of each build on each machine. Ranges cover all runs.

## Results

### Bare verification, in Schnorr checks

| Type | Implementation | Apple M4 | x86 Xeon |
| --- | --- | --- | --- |
| ML-DSA-44 | node, native | 0.75-0.77 | 0.84-0.89 |
| ML-DSA-44 | node, portable C | 1.86-1.92 | 2.06-2.12 |
| ML-DSA-44 | liboqs | 1.49-1.57 | 0.50-0.53 |
| ML-DSA-87 | liboqs | 4.45-4.68 | 1.18-1.24 |
| SLH-DSA-SHA2-128s | liboqs | 15.7-17.6 | 14.2-15.5 |
| SLH-DSA-SHA2-256s | liboqs | 34.1-36.7 | 32.4-35.0 |

On x86, liboqs verifies ML-DSA-44 about 1.7× faster than the prototype's mldsa-native AVX2
path. On the M4 it is about 2× slower than the prototype's NEON path. So a figure for one type
is only as good as the implementation behind it.

### Worst-case block vs today's, RDPS off (520-byte chunks)

| Type | Implementation | Chunks per check | M4, weight 50 | M4, weight 100 | x86, weight 50 | x86, weight 100 |
| --- | --- | --- | --- | --- | --- | --- |
| ML-DSA-44 | node, native | 8 | 0.77-0.80× | 0.39-0.40× | 0.86-0.91× | 0.43-0.46× |
| ML-DSA-44 | node, portable C | 8 | 1.87-1.91× | 0.94-0.95× | **2.07-2.13×** | 1.04-1.07× |
| ML-DSA-87 | liboqs | 14 | **4.52-4.61×** | **2.26-2.30×** | 1.21-1.26× | 0.61-0.63× |
| SLH-DSA-SHA2-128s | liboqs | 17 | **15.5-17.3×** | **7.7-8.6×** | **14.1-15.2×** | **7.1-7.6×** |
| SLH-DSA-SHA2-256s | liboqs | 59 | **9.4-10.0×** | **9.4-10.0×** | **9.0-9.5×** | **9.0-9.5×** |

- ML-DSA-44, ML-DSA-87 and SLH-DSA-128s are limited by weight: about 79,800 checks at 50 and
  39,900 at 100. Those figures don't depend on how the attacker copies chunks.
- SLH-DSA-256s is limited by script bytes instead: copying 59 chunks costs 179 bytes per check,
  more than either weight, so 22,290 checks fit at 50 or 100 alike. A cheaper way of copying
  would allow more checks, so this figure is a lower bound.

### Worst-case block vs today's, RDPS on (32-byte chunks)

| Type | Chunks per check | Bytes per check | Checks per block | M4 | x86 |
| --- | --- | --- | --- | --- | --- |
| ML-DSA-44 (node, native) | 118 | 356 | 11,207 | 0.17-0.18× | 0.15-0.16× |
| ML-DSA-44 (node, portable C) | 118 | 356 | 11,207 | 0.32-0.33× | 0.32-0.33× |
| ML-DSA-87 | 227 | 910 | 4,384 | 0.29-0.30× | 0.09-0.10× |
| SLH-DSA-SHA2-128s | 248 | 994 | 4,014 | 0.82-0.91× | 0.74-0.79× |
| SLH-DSA-SHA2-256s | 935 (copies exceed the stack limit) | about 31,700 | 125 | 0.05-0.06× | 0.05× |

With RDPS on, copying 32-byte chunks is so expensive in script bytes that weight doesn't bind
for any type, at 50 or 100. Every type stays under today's worst case. SLH-DSA-128s comes closest,
at 0.74-0.91× across both machines. These figures are limited by bytes, so a cheaper way of copying would raise them.

## What weight would match today's worst case (RDPS off)

Weight for equal worst case ≈ 50 × (one check in Schnorr checks), for the types limited by
weight:

| Type | Implementation | Weight for equal worst case |
| --- | --- | --- |
| ML-DSA-44 | node, native | about 38-45 |
| ML-DSA-44 | node, portable C | about 93-107 |
| ML-DSA-87 | liboqs, x86 AVX2 | about 59-62 |
| ML-DSA-87 | liboqs, M4 | about 220-235 |
| SLH-DSA-SHA2-128s | liboqs | about 710-880 |
| SLH-DSA-SHA2-256s | liboqs | about 1,600-1,850, and only once a weight above 179 makes weight the binding limit |

## Conclusions

1. **The weight of 50 that #52 sets for every MASS type is far too low for SLH-DSA.**
   - With RDPS off, SLH-DSA-128s allows a block 14-17× today's worst case and SLH-DSA-256s
     9-10×, on both machines.
   - Doubling the weight to 100 halves the SLH-DSA-128s figure and does nothing for 256s, whose
     limit is script bytes.
   - SLH-DSA needs its own weight, several hundred to about 1,800 per check, or a cap on SLH-DSA
     checks per input.
2. **ML-DSA-87 depends on the implementation:** 1.2× at weight 50 with liboqs's AVX2 code on
   x86, but 4.5× with the liboqs build on the M4. At 100 it is at most 2.3×. Measuring it with a
   native implementation on both platforms would settle its weight. Estimate: liboqs puts
   ML-DSA-87 at 2.4-3.0× the cost of ML-DSA-44, and the node's native ML-DSA-44 is
   0.75-0.89 Schnorr checks, so a native ML-DSA-87 would need about 90-135.
3. **ML-DSA-44 at 100** stays at or below today's worst case except with portable C on x86
   (1.04-1.07×), the same as the earlier script-level measurements.
4. **RDPS hides the problem.** With 32-byte chunks every type stays under today's worst case,
   because copying chunks costs so many bytes. Under Protocol Federalism a node can run the PQ
   suite with RDPS off, so the weights must hold without RDPS.

## Caveats

- Verification is measured. Block times are derived from measured parts, and the model's
  ML-DSA-44 predictions are within 6% of script-level measurements.
- The copy method (`OP_PICK`) is an assumption. It affects only the figures limited by bytes:
  SLH-DSA-256s with RDPS off, and everything with RDPS on. A cheaper method would make those
  figures larger.
- liboqs's SLH-DSA is a general-purpose implementation. SHA-NI or multi-buffer SHA-256 code
  could verify faster, which would lower the SLH-DSA figures. They are what a node using a
  general-purpose library would see.
- Reconstructing a key or signature from chunks also costs a concatenation, which isn't
  modelled. It is negligible next to SLH-DSA verification.
- The x86 machine is a shared 2-vCPU cloud runner.
