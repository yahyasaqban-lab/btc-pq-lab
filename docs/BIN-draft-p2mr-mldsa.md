| BIN-2026-XXXX | P2MR with `OP_CHECKSIG_MLDSA`
| :------------ | :----------------
| Revision      | 000 (draft, not yet submitted)
| Author        | Yahya Saqban
| |
| Layer         | Consensus (soft fork)
| Status        | Draft
| License       | CC0-1.0
| |
| Discussion    | (none yet)
| Aliases       | [BIP-360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) (P2MR only)

## Abstract

Activates P2MR (BIP-360) on Bitcoin Inquisition and adds one post-quantum
signature check usable inside P2MR script trees: `OP_CHECKSIG_MLDSA`,
verifying FIPS 204 ML-DSA-44 signatures under a new leaf version whose stack
element limit fits ML-DSA keys and signatures.

## Specification

### P2MR

As BIP-360: witness version 2, 32-byte program, not P2SH. Script path only;
the control block is `1 + 32*m` bytes, the low bit of the control byte must
be 1, the leaf version is `c[0] & 0xfe`, and a leaf at depth zero succeeds
without executing its script.

### Leaf version 0xc2

Inside P2MR only, leaf version `0xc2` (control byte `0xc3`) executes exactly
as BIP-342 tapscript (leaf version `0xc0`), except that the maximum size of a
stack element, both in the initial witness stack and for pushes in the
script, is 4000 bytes instead of 520. In P2TR, `0xc2` remains an unknown leaf
version.

### `OP_CHECKSIG_MLDSA` (0xc4)

Replaces `OP_SUCCESS196` in tapscript (any leaf version that executes as
tapscript, P2TR or P2MR). Stack: `<sig> <pubkey>` -> `<bool>`.

1. Fail if fewer than 2 stack elements.
2. If `sig` is non-empty, subtract 100 from the validation weight budget
   (BIP-342); fail if the budget becomes negative.
3. Fail if `pubkey` is not exactly 1312 bytes.
4. If `sig` is empty, pop both elements and push an empty vector (false).
5. Otherwise `sig` must be 2420 bytes (hash type `SIGHASH_DEFAULT`) or 2421
   bytes, whose last byte is the hash type and must not be 0x00; fail
   otherwise. Hash types are as BIP-341 (no ANYPREVOUT types).
6. Compute the BIP-342 signature message with `key_version = 0x02`.
7. Fail unless pure ML-DSA-44 verification (FIPS 204 Algorithm 3, empty
   context string) of the 2420-byte signature over the 32-byte message
   succeeds under `pubkey`.
8. Pop both elements and push `0x01`.

Because 1312- and 2420-byte elements exceed 520 bytes, the opcode is only
usable in practice under leaf version `0xc2`.

### Interaction with OP_INTERNALKEY and ANYPREVOUT

P2MR has no internal key. In a P2MR leaf, `OP_INTERNALKEY` and the 1-byte
`BIP118_PUBKEY_PREFIX` public key form of `OP_CHECKSIG(VERIFY|ADD)` fail
script execution.

### Policy

P2MR inputs are standard while the deployment is active. Annexes are
non-standard. Leaf `0xc0` keeps the 80-byte tapscript stack item limit;
leaf `0xc2` has no additional policy limit on element size.

## Rationale

* **key_version 2**: domain-separates ML-DSA signature messages from
  Schnorr (0) and ANYPREVOUT (1) messages.
* **Validation weight 100**: ML-DSA-44 verification measured at about twice
  the cost of a Schnorr verification; the witness size alone already gives
  a large budget (over 3,700 bytes per ML-DSA check).
* **Per-leaf-version element limit**: leaves existing tapscript semantics
  untouched. See `size-limit-alternatives.md` for the alternatives.

## Reference implementation

`p2mr-mldsa` branch on Bitcoin Inquisition 29.x. ML-DSA verification uses
vendored mldsa-native v2.1.0, built verification-only.

## Test vectors

The BIP-360 construction vectors are checked against the consensus
commitment code (`p2mr_bip360_vectors`). Spend vectors for
`OP_CHECKSIG_MLDSA` are to be added.
