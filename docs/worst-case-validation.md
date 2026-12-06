# Worst-case block validation: ML-DSA-44 vs Schnorr

Can an attacker build a block that takes longer to validate with
`OP_CHECKSIG_MLDSA` than is possible today? Measured in the prototype
(branch `p2mr-bip360-0.13`, test `p2mr_worst_case_block_validation`).

## Setup

Tapscript limits signature checks per input by a validation weight budget
of witness size + 50; a Schnorr check costs 50 and, in this proposal, an
ML-DSA-44 check costs 100. The densest input puts one key in the leaf and
one signature in the witness, checks them again and again
(`OP_2DUP OP_CHECKSIG OP_VERIFY`), and pads the witness so it pays for
every check. A single input filling the block is the attacker's best
choice, since Bitcoin Core validates inputs in parallel but each input on
one thread.

* Witness about 3.99 MB (a full block of 4M weight units, less the
  transaction and coinbase).
* Signatures are valid (an invalid one stops validation early).
* No signature cache.
* Release build, one thread; median of 5 runs, repeated 3 times, on an
  Apple M4 and on an Intel Xeon Platinum 8581C (2 vCPU GitLab shared
  runner, `.gitlab-ci.yml` on the prototype branch).
* ML-DSA-44 uses mldsa-native v2.1.0, both as portable C and with its
  native backends (build option `WITH_MLDSA_NATIVE`: AArch64 NEON with
  SHA-3 instructions; x86-64 AVX2).

The budget itself is tested: a witness pays for exactly
floor((size + 50) / 100) ML-DSA checks, and one more fails
(`p2mr_validation_weight_bounds_mldsa_checks`).

## Results

| Machine | Signature | Per check | Worst-case block |
| --- | --- | --- | --- |
| Apple M4 | Schnorr (weight 50, 79,796 checks) | 14.5-15.1 us | 1.15-1.20 s |
| Apple M4 | ML-DSA-44, portable C (weight 100, 39,900 checks) | 27.9 us | 1.11 s |
| Apple M4 | ML-DSA-44, native (weight 100, 39,900 checks) | 11.5 us | 0.46 s |
| Xeon 8581C | Schnorr (weight 50, 79,796 checks) | 36.4-38.9 us | 2.90-3.10 s |
| Xeon 8581C | ML-DSA-44, portable C (weight 100, 39,900 checks) | 73.6-83.6 us | 2.94-3.34 s |
| Xeon 8581C | ML-DSA-44, native AVX2 (weight 100, 39,900 checks) | 34.0-34.2 us | 1.36 s |

| Machine, build | One ML-DSA-44 check, in Schnorr checks | Worst-case block vs Schnorr's | Weight for equal worst case |
| --- | --- | --- | --- |
| M4, portable C | 1.85-1.91 | 0.92-0.95x | 93-96 |
| M4, native | 0.76-0.79 | 0.38-0.39x | 38-40 |
| Xeon, portable C | 1.92-2.22 | 0.96-1.11x | 96-111 |
| Xeon, native AVX2 | 0.88-0.90 | 0.44-0.45x | 44-45 |

* With the native backends, an ML-DSA-44 check is cheaper than a Schnorr
  check on both machines, and a weight of 100 keeps the worst-case block
  at **under half** of today's worst case: a margin of more than 2x.
* With portable C, 100 is about break-even (slightly under on ARM, up to
  11% over on the noisy x86 VM).
* So the weight of 100 is safe if nodes use the native backends, and is
  the right order of magnitude either way. Whether consensus code should
  depend on assembly is a separate review question; mldsa-native's
  AArch64 and x86-64 assembly is formally verified upstream, which helps.
* All P2MR tests, including the spend vectors, pass with the native
  backends on both machines; the full unit test binary passes on the M4.

## Caveats

* Two machines, one of them a shared cloud VM. Dedicated x86 hardware
  would narrow the x86 range.
* Runtime selection: mldsa-native is built twice (portable C and native)
  and the node picks one on first use. On x86-64 it uses AVX2 only if
  CPUID reports AVX2, BMI2 and POPCNT and XGETBV shows the OS saves YMM
  state (the checks Bitcoin Core makes for SHA-256); on AArch64 it uses
  NEON. Tested: both implementations agree on 128 valid signatures and on
  single-bit corruptions of signature, key and message; the Xeon selects
  AVX2 (0.87-0.91 Schnorr checks per ML-DSA check, worst-case block
  0.44-0.46x); under qemu as a Nehalem CPU (no AVX) the same binary
  selects portable C and passes the ML-DSA, spend and BIP-360 vectors.
* Repeating one key lets an implementation cache the unpacked public key;
  this one doesn't, so the measurement is the worst case for that too.
