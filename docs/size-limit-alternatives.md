# Fitting post-quantum signatures into tapscript: options for the 520-byte limit

ML-DSA-44 public keys are 1,312 bytes and signatures 2,420 bytes. Tapscript
stack elements are capped at 520 bytes (`MAX_SCRIPT_ELEMENT_SIZE`), so any
post-quantum `CHECKSIG` has to deal with that limit. Recommendation: keep the
per-leaf-version limit (option A) for experiments, and build option B for
comparison before proposing anything.

## A. Raise the limit under a new leaf version (implemented)

Leaf `0xc2` in P2MR allows 4,000-byte elements; everything else keeps 520.

* Simple: the opcode receives the whole key and signature; about 10 lines of
  consensus change beyond the opcode.
* Existing tapscript, P2TR and legacy limits are untouched.
* **Cost: stack memory.** With `MAX_STACK_SIZE` = 1000, a script that
  `OP_DUP`s large elements can hold up to 4 MB of stack (1000 × 4,000)
  instead of 520 kB. Mitigation if needed: cap total stack bytes for this
  leaf version, for example at the witness size plus a constant.
* Other opcodes (`OP_CAT`, hashing) see larger inputs; their limits need a
  review per opcode under this leaf version.

## B. Keep 520 bytes and split data into chunks

The opcode takes the key and signature as chunks of at most 520 bytes:
`<sig_1> .. <sig_n> <n> <pk_1> .. <pk_k> <k> OP_CHECKSIG_MLDSA`, and joins
them before verifying.

* Keeps the 520-byte stack invariant; no memory change.
* About 8 extra bytes per spend for pushes and counts (5 sig chunks + 3 key
  chunks + 2 counts).
* Opcode semantics are more complex (variable stack consumption, chunk-size
  rules to avoid malleability: every chunk but the last must be exactly 520
  bytes).
* Keys in the leaf script also have to be chunked, which makes scripts
  harder to read and to template.

## C. Commit to the key, carry the data outside the stack

The leaf commits to `SHA256(pk)` (32 bytes), and the opcode reads the key and
signature from the annex or a new witness field, checking the key against
the commitment.

* Smallest leaf scripts; nothing large ever goes on the stack.
* Needs annex semantics (currently undefined and non-standard) or a new
  witness structure, which is a much larger design and review effort.
* Signature data is no longer visible to script, which rules out
  script-level tricks on it (probably a feature).

## D. Commit to the key only

The leaf holds `SHA256(pk)` and the witness supplies the key. This doesn't
avoid the limit, because the key must still be revealed as a stack element.
It only helps scripts that reference the same key many times.

## Summary

| Option | Stack invariant | Consensus complexity | Extra bytes per spend | Main risk |
| --- | --- | --- | --- | --- |
| A. Leaf-version limit | Changed (one leaf version) | Low | 0 | Stack memory |
| B. Chunking | Kept | Medium | About 8 | Malleability rules, script ergonomics |
| C. Annex or new field | Kept | High | Small | Large new design |
| D. Key hash | Not solved | Low | +32 | Doesn't fix the limit |
