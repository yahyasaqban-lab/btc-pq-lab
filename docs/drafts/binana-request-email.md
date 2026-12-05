# Email to Anthony Towns: BIN number request (ready, not yet sent)

**To:** aj@erisian.com.au
**Subject:** BIN request: P2MR with OP_CHECKSIG_MLDSA
**Attach:** 0001-Introduce-BIN-2026-0004-for-P2MR-with-OP_CHECKSIG_ML.patch

Hi AJ,

I'd like to request a binana number for a proposal: P2MR (BIP-360) with an OP_CHECKSIG_MLDSA opcode verifying ML-DSA-44 signatures, under a new leaf version that allows 4000-byte stack elements.

My GitHub account is currently restricted (I can't fork), so I can't open a pull request. The entry is attached as a git patch against binana master, and is also here:
https://gitlab.com/yahyasaqban/binana/-/blob/bin-2026-0004-p2mr-mldsa/2026/BIN-2026-0004.md

I used BIN-2026-0004, since 0003 looks taken by the open simplicity PR; please renumber as you see fit. The reference implementation is on Inquisition 29.x, with 14 spend test vectors:
https://gitlab.com/yahyasaqban/bitcoin-inquisition-p2mr/-/tree/p2mr-mldsa

Thanks,
Yahya Saqban
