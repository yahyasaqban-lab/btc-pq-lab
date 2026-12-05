# Draft: question for the BIP-360 authors (not sent)

**Subject:** BIP-360: relay policy for depth-zero spends?

Hi all,

I've been implementing P2MR as specified in the merged BIP-360 (0.12.0) on
Bitcoin Inquisition, together with an experimental ML-DSA-44 leaf version, and
I have a question about depth-zero trees.

The BIP makes depth-zero script trees anyone-can-spend, "while still allowing
them to be repurposed in a future soft-fork". For that repurposing to be safe,
it seems that spends of depth-zero trees should be non-standard from the start,
in the same way as unknown leaf versions, OP_SUCCESSx and unknown witness
versions. Otherwise, depth-zero spends relayed and mined today could become
invalid under the later soft fork, and outputs created with a single leaf by
mistake are swept by whoever sees the first spend.

The BIP doesn't currently say anything about policy for this case. In my
prototype I made depth-zero spends fail under
`SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION` with a dedicated error,
and they stay valid by consensus.

Would you consider adding a sentence recommending this (or another) policy to
the BIP, so implementations agree on it?

Separately, I checked the construction vectors in
`bip-0360/ref-impl/common/tests/data` against my consensus code; all 13 match.

Thanks,
Yahya Saqban
