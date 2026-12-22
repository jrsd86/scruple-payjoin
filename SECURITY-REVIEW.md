# Internal engineering review • 2026-12-22

Scope covers application behavior in this two-process harness. This is a review by the implementation author. It does not audit the upstream node, SQIsign, RandomX, Rust dependencies or macOS runtime.

| Finding | Treatment and evidence | Residual risk |
|---|---|---|
| The first demo knew the sender's change ahead of HTTP and relied on parent/child pipes. | Each role now runs independently with an invitation. Bob checks his local invoice and both prevouts. The manual test uses distinct launches. | Bob trusts a manually selected price. Alice trusts the invitation. No remote identity binding. |
| Unsigned offers allowed a party to request a signature without demonstrating ownership. | Receiver::respond requires a SignedOffer and checks an SQIsign proof covering the tip, amount, addresses, session and sender coin. Mutation tests cover changed terms and tip. | Bob discloses a funding address during setup. A valid owner can still probe or abandon. Callers still pin invoice terms and session locally. Cross-protocol signing needs independent review. |
| A peer could extend a read by sending data slowly. | Offer calls share one absolute deadline across connect, write and read. Reads check absolute deadlines and a 16 KiB bound. Requests have an 8 s read budget. Truncation and expired reads are tested. | One bad connection can end this one-shot demo. Work already running, RPC and mining have no global cancellation guarantee. |
| A recipient might divert change or inflate fees. | The sender reconstructs exact outputs and checks the receiver signature first. Tests include a valid new receiver signature over a reduced change output. Arithmetic is checked. | A separate devnet test confirms unequal inputs and checks both created outpoints. Only one input per party, one rate and single-key outputs are covered. |
| A positional reference can change on a fork or conflict with an in-flight spend. | The suite tests a competing branch, stale prevouts, a conflicting mempool spend and post-confirmation resubmission. | No durable UTXO reservation or recovery. A timeout cannot revoke a signature. Alice submits locally before Bob acknowledges. A lost confirmation test checks that Alice reports an unknown outcome after Bob confirms. No automatic retry is performed. |
| Payment privacy is weak in this fixture. | Both inputs have exactly one XSL. At the default amount, 1.1 minus 1 reveals Bob's net 0.1 XSL. The demonstration uses a predictable funding history. | No claim of amount hiding or unlinkability. Coin selection and comparison with ordinary spends remain open. |
| Session metadata is visible. | Addresses bind to 127.0.0.1. Independent memory and cookie files reduce accidental cross-use. | Plain HTTP, terminal history and process arguments expose metadata locally. An invitation is not a secure authentication mechanism. Wallet keys live in process memory. |

The devnet guard is in the CLI and chain lookup. Upstream dependencies support other networks. The harness does not load user wallets. Test coverage does not establish production safety. Before any wider use, review recipient authentication, parser interoperability, durable reservations, authenticated transport, session binding and interruption recovery, then measure privacy with representative UTXOs.


## Privacy control and limitations

For known equal-input PayJoin the larger output minus one input is exactly the payment. The ordinary two-input control in tests/privacy.rs matches the amount pattern, signature count and serialized size for five payment amounts. Its actual payment is 1 XSL higher. Outpoints, funding history and address ownership differ. The CLI mines the sender coin first and the receiver coin second. This recognizable setup makes no privacy claim defensible from the amount comparison alone.

The interruption test drops the last acknowledgment after Bob checks the block. It does not cover power failure, disk persistence or reconciliation after restart. Deadlines bound I/O. They cannot interrupt work already executing inside a signing or validation call.


## 0.2.3 fee and linkability review

The signed offer carries the absolute fee. The pj3 digest also binds the pinned rate. Both parties compute the expected quote from local coins. Final validation checks the realized debit and size. Signed offers with zero, off-by-one, legacy fixed or excessive fees are rejected when the expected fee is 604. A separate test covers the 602/603-byte encoding boundary. This is a single-key, two-input policy with a fixed maximum. It does not support fee negotiation, fee replacement or arbitrary relay policy.

The additional history tests compare automatic and explicit coin selection. The topology test compares deliberate address reuse at height 3 with fresh funding to measure later linkage. This setup is confined to the test. See research/REPORT.md for the distinction between a public graph edge, an ownership inference and a protocol classification. The ordinary control passes only mature coins to the wallet selector.
