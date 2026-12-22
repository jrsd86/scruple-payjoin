# Study 02 — Fee policy, observable features and later spends

22 December 2026 · Scruple PayJoin 0.2.3 · Disposable local devnet

## Summary

With the pinned wallet's one-grain-per-byte policy, the default spend now pays 604 grains for 604 bytes. The same-size ordinary control pays 604 with no fee override. The previous 396-grain difference disappears in this fixture. This does not establish that the transaction is anonymous or typical. The equal-input demo still reveals the payment to an observer who knows it is PayJoin.

## Fees and authorization

The payer authorizes a payment and an exact fee, not an open-ended rate. The fee is capped at 1,000 grains and bound to the session, current tip, terms and pinned rate in the pj3 offer proof. Both roles reconstruct the transaction from local coins. The payer checks the final byte count and validated fee.

In tests/privacy.rs we compare the collaborative spend against the pinned wallet with explicit inputs, no fee override and the same recipient output. The ordinary payment includes the value the recipient contributed to the collaborative spend. A separate one-input ordinary payment uses the same net amount as PayJoin.

At a payment of 99,983,014 grains, 16,986 remain before fees. A fee of 602 leaves 16,384 in change, requiring an additional encoding byte. A fee of 603 leaves 16,383, shrinking the transaction to 602 bytes. Both the wallet and this implementation use 603. The extra grain is authorized up front. Both adjacent values and the dust floor are tested. This narrow exception does not allow the peer to round up a fee.

## Label-free comparison

tests/history.rs uses one six-block devnet snapshot. Two wallets each hold a 1 XSL coinbase and a 0.28 XSL transfer. Five collaborative alternatives are compared with five ordinary automatic selections and five explicit two-input selections. All fifteen transactions are signed and checked separately by mempool preflight. The alternatives conflict and are not mined together.

The comparison pays the full recipient output in the ordinary controls. It tests whether an alternative economic interpretation exists. It does not compare the cost of sending the same net amount. The recipient output can differ from the net payment by the value of the recipient input.

| Sender input | Receiver input | Payment | Automatic inputs | Automatic feature match | Manual feature match |
|---:|---:|---:|---:|---|---|
| 28,000,000 | 100,000,000 | 7,000,000 | 2 | Yes | Yes |
| 100,000,000 | 28,000,000 | 7,000,000 | 1 | No | Yes |
| 100,000,000 | 28,000,000 | 71,999,000 | 1 | No | Yes |
| 100,000,000 | 28,000,000 | 71,999,001 | 1 | No | Yes |
| 100,000,000 | 28,000,000 | 80,000,000 | 2 | Yes | Yes |

score.py shuffles the rows and passes only sorted input amounts, sorted output amounts, serialized size, signer count and fee to a separate observer process. Labels are used for scoring. The rule rejects incompatible shapes and fees, then flags a two-input spend when the larger input alone could cover either output plus the observed fee. Otherwise it abstains. This is a heuristic designed with knowledge of the experiment. There is no independent holdout, machine learning or outside reviewer.

| Actual family | Flagged collaborative | Called ordinary | Unresolved |
|---|---:|---:|---:|
| Collaborative | 3 | 0 | 2 |
| Ordinary automatic | 0 | 3 | 2 |
| Ordinary manual | 3 | 0 | 2 |

The same five collaborative rows appear in both comparisons. The manual controls produce three false positives. The two matched automatic pairs and five matched manual pairs impose hard limits on a deterministic classifier using only these fields. Even with hindsight, it can label at most 8 of 10 automatic-comparison rows and 5 of 10 manual-comparison rows correctly. These are sample-specific ceilings, not measured accuracy. The cases were intentionally chosen, including two adjacent boundary payments. These counts say nothing about population frequencies.

Use `python3 research/score.py < research/observations.log` to rerun the observer on saved rows. The project README explains how to regenerate the rows.

## Subsequent spending

tests/topology.rs runs four independent histories. The payer funds the first or second input, or owns both in the ordinary control. A deliberately reused payer address receives another coinbase at height 3 in the first three histories. In the fourth history the payer uses a fresh address at height 3. It is immature at the initial spend and excluded from automatic wallet selection. At height 4 the payment confirms. Both original inputs are spent, both outputs are present, and the older coin becomes eligible for a height-5 spend.

A one-input alternative spending change alone passes preflight. A different transaction combines change with the height-3 coin and confirms in block 5. In the three reuse runs, the reused address links to input heights 1, 2 and 1 respectively. This is a public co-spending relationship and an address match. Attribution still depends on assumptions about who constructed the child. The single-input control has no such co-input edge. Both child alternatives pay 1,000,000 grains with explicit coin selection. The fourth case still combines two coins but yields no direct address match to either parent input. The experiment deliberately creates address reuse and cannot estimate its frequency. It demonstrates no general method for deciding whether the parent was collaborative.

## Limits and next work

The CLI still uses two equal-value coinbases in a fixed order. No production selection algorithm was changed. A future study should use many independent histories, varied funding depths, longer spending chains and a held-out rule evaluation. No recommendation to merge inputs for privacy follows from this tiny experiment. No mainnet data or remote traffic was used.
