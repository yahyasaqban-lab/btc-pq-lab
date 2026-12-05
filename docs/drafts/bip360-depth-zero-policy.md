# Email to the BIP-360 authors (ready, not yet sent)

**To:** hunter@surmount.systems, ethan.r.heilman@gmail.com, isabel.duke@gmail.com
**Subject:** BIP-360: relay policy for depth-zero spends?

Hi Hunter, Ethan and Isabel,

I've been implementing P2MR as specified in BIP-360 (0.12.1) on Bitcoin Inquisition 29.x, together with an experimental ML-DSA-44 leaf version, and I have a question about depth-zero trees.

Since 0.12.0 (bitcoin/bips#2198), depth-zero script trees are anyone-can-spend, "while still allowing them to be repurposed in a future soft-fork". For that repurposing to be safe, it seems spends of depth-zero trees should be non-standard from the start, in the same way as unknown leaf versions, OP_SUCCESSx and unknown witness versions. Otherwise depth-zero spends relayed and mined today could become invalid under the later soft fork, and outputs created with a single leaf by mistake are swept by whoever sees the first spend. One review comment on #2198 suggested handling this through policy, but the merged text doesn't say anything about relay for this case.

In my prototype, depth-zero spends stay valid by consensus but fail under SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION with a dedicated error:
https://github.com/yahyasaqban-lab/bitcoin-inquisition-p2mr/tree/p2mr-mldsa

At least one other implementation reportedly makes these spends non-standard too, so it might be worth having the BIP say which policy implementations should use. Would you consider adding a sentence recommending one?

Separately, the BIP-360 construction vectors pass against my consensus code, and I've published spend vectors for the ML-DSA leaf, along with a mainnet scan of UTXOs with exposed public keys:
https://github.com/yahyasaqban-lab/btc-pq-lab

Thanks for the work on this,
Yahya Saqban
