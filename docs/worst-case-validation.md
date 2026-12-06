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
* ML-DSA-44 uses mldsa-native's portable C code (no assembly backends).

The budget itself is tested: a witness pays for exactly
floor((size + 50) / 100) ML-DSA checks, and one more fails
(`p2mr_validation_weight_bounds_mldsa_checks`).

## Results

| Machine | Signature | Checks per block | Block validation | Per check |
| --- | --- | --- | --- | --- |
| Apple M4 | Schnorr (weight 50) | 79,796 | 1.16-1.20 s | 14.6-15.1 us |
| Apple M4 | ML-DSA-44 (weight 100) | 39,900 | 1.11 s | 27.9 us |
| Xeon 8581C | Schnorr (weight 50) | 79,796 | 2.90-3.05 s | 36.4-38.3 us |
| Xeon 8581C | ML-DSA-44 (weight 100) | 39,900 | 2.94-3.34 s | 73.6-83.6 us |

| Machine | One ML-DSA-44 check, in Schnorr checks | Worst-case block vs Schnorr's | Weight for equal worst case |
| --- | --- | --- | --- |
| Apple M4 | 1.85-1.91 | 0.92-0.95x | 93-96 |
| Xeon 8581C | 1.92-2.22 | 0.96-1.11x | 96-111 |

* On ARM, a weight of 100 keeps the worst case slightly below today's.
* On x86 with portable C, a weight of 100 is about break-even: the worst
  ML-DSA block took between 4% less and 11% more time than the worst
  Schnorr block. The shared runner is noisy, so the spread is wide.
* So 100 is the right order of magnitude but has no safety margin on x86.
  Two ways to get one: build mldsa-native with its native backends (AVX2
  on x86, AArch64 on ARM), which speed up verification, or raise the
  weight to about 120 for the portable build.

## Caveats

* Two machines, one of them a shared cloud VM. Dedicated x86 hardware
  would narrow the x86 range.
* mldsa-native's native backends (AArch64, AVX2) would make ML-DSA
  faster, which only lowers the ratio; the portable build is the
  conservative case. Measuring the native backends is the next step.
* Repeating one key lets an implementation cache the unpacked public key;
  this one doesn't, so the measurement is the worst case for that too.
