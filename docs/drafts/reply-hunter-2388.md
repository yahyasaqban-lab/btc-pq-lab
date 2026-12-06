# Reply to Hunter Beast re bitcoin/bips#2388 (ready, not yet sent)

Reply in the existing thread (Reply all).

Hi Hunter,

Thanks, I hadn't seen it. Tested ACK 59520473c15be207f36155a0c83f0351de260436.

Restoring depth-zero execution fixes the problem I wrote about, and fixes it better than a relay rule would: a single-leaf tree built by reused Taproot wallet code is no longer free money.

What I tested, in my independent implementation on Bitcoin Inquisition 29.x:
- Switched it to 0.13.0: depth-zero leaves execute, and I dropped my depth-zero relay rule since it is no longer needed.
- Ran the PR's p2mr_spending.json: all 12 valid inputs verify, with the expected witnesses, and each of the 11 invalid spends fails with the stated error.
- As a control, putting back the 0.12 auto-success rule makes exactly one vector fail, p2mr_spend_depth_zero_missing_signature, so the vectors do pin down the change.
- A depth-zero ML-DSA-44 leaf is an ordinary, standard spend under 0.13.

Branch: https://gitlab.com/yahyasaqban/bitcoin-inquisition-p2mr/-/tree/p2mr-bip360-0.13

My GitHub account is temporarily restricted, so I can't comment on the PR myself. Feel free to relay this there.

On conduition's privacy point: I'd keep 0.13's note that wallets and relay policy can discourage depth zero, rather than enforcing it in consensus.

Thanks,
Yahya
