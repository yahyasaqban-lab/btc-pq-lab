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
* Apple M4, release build, one thread; median of 5 runs, repeated 3 times.
* ML-DSA-44 uses mldsa-native's portable C code (no assembly backends).

The budget itself is tested: a witness pays for exactly
floor((size + 50) / 100) ML-DSA checks, and one more fails
(`p2mr_validation_weight_bounds_mldsa_checks`).

## Results

| | Checks per block | Block validation | Per check |
| --- | --- | --- | --- |
| Schnorr (weight 50) | 79,796 | 1.16-1.20 s | 14.6-15.1 us |
| ML-DSA-44 (weight 100) | 39,900 | 1.11 s | 27.9 us |

* One ML-DSA-44 check costs **1.85-1.91** Schnorr checks.
* With a weight of 100, the worst-case ML-DSA block takes **0.92-0.95x**
  as long as today's worst-case Schnorr block, so the proposal does not
  raise the worst case.
* A weight of about 93-96 would make them equal; 100 leaves a small margin.

## Caveats

* One machine (ARM). The ratio should be measured on x86 too, where
  libsecp256k1 and mldsa-native both have different performance profiles.
* mldsa-native's assembly backends (AArch64, AVX2) would make ML-DSA
  faster, which only lowers the ratio; the portable build is the
  conservative case.
* Repeating one key lets an implementation cache the unpacked public key;
  this one doesn't, so the measurement is the worst case for that too.
