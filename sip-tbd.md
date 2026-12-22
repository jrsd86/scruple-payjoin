```text
SIP: TBD
Title: Interactive two-party collaborative spends for Scruple devnet
Author: jrsd86
Status: Draft
Type: Standards Track
Layer: Applications
Created: 2026-12-22
License: MIT
```

# Interactive two-party collaborative spends for Scruple devnet

## 1. Executive summary and motivation

A recipient can contribute an input to a payment. This provides a counterexample to the assumption that every input necessarily belongs to one spender. A wallet-level protocol suffices because Scruple supports multiple single-key authorizations over a common transaction. This draft specifies an application-layer experiment for two peers on local devnet. No third party selects the inputs, holds keys or approves the spend.

## 2. Design goals and non-goals

Each participant independently validates the chain, the terms and the final spend. The payer controls the total debit. The receiver contributes one coin and receives its value plus the invoice amount. Neither participant needs to trust a coordinator.

The experiment excludes remote transport, persistent reservations, live wallets, multisignature inputs and fallback payments. It does not implement Bitcoin BIP 78 or PSBT. It makes no anonymity guarantee.

## 3. Normative specification

### Exchange order and framing

The local invoice commits to an integer payment P in [5000, 99994000] grains, a fresh 32-byte destination hash and a random 32-byte session. The invitation encodes decimal loopback port, session hex and destination hex separated by hyphens. The payer MUST independently agree to P. A session MUST be consumed after one attempt. Reject unexpected steps, malformed envelopes and mismatched values. No fallback transaction exists.

Each exchange opens a fresh loopback connection. Use POST /devnet/pj3/{session-hex}/{step} HTTP/1.0 and HTTP/1.0 200 OK. Each start line is followed in order by Content-Type: application/json, Content-Length: decimal byte count and a blank line with CRLF endings. Read exactly the declared number of UTF-8 JSON bytes. Close the connection after the response. Cap messages at 16384 bytes including headers. The implementation reserves an additional conservative header allowance when sending. Use lower-case hex for binary blocks, raw transactions, pubkeys and signatures. Hash fields in JSON use arrays of 32 unsigned bytes. Amounts are integer grains. Source structs in src/lib.rs, src/proof.rs and the pinned upstream wallet define the current JSON profile. A stable implementation-independent schema and test vectors are required before standardization.

1. **invoice** sends P. Return the receiver funding address hash. This is local fixture setup.
2. **fund** sends three serialized devnet blocks as a JSON array of hex strings. The receiver independently validates them from genesis and returns the tip hash. The demo uses coinbases at (1,0,0) and (2,0,0), giving the sender and receiver 100000000 grains each. These setup steps replace external chain synchronization in the lab only.
3. **offer** sends a SignedOffer. Verify the local tip, session, recipient, amount, complete sender prevout and possession proof. Check ownership and maturity before signing. Return the session and the receiver-signed PartialTx. Limit this phase to 45 seconds after funding at the receiver. The sender independently enforces one 45-second deadline covering connection, request and response.
4. **final** sends the complete transaction hex after sender checks and local RPC submission. Require the previously agreed txid and successful local node validation. Return the txid. Never infer settlement from this acknowledgment.
5. **confirm** sends the fourth devnet block. Both parties MUST verify inclusion, spent inputs, balances and matching block hashes. Return the new tip. The harness closes after this exchange. A missing final response MUST NOT trigger an automatic retry. The sender reports an unknown settlement outcome after a failed submission or acknowledgment. Receiver admission deadline is 180 seconds from setup. The fixture has no public deployment or restart recovery.

### Possession and spend policy

The pj3 profile is incompatible with pj2. Reject missing fee fields and old request paths. The sender MUST price the offer from both locally resolved devnet inputs before signing. The receiver MUST recompute F from the same inputs and pinned invoice. The sender MUST reconstruct and verify the proposed outputs before signing. Payment plus F is the authorized debit. Neither party can negotiate a higher fee in the reply.

Start with F = 0. Construct the two canonical outputs and serialize the unsigned body including the empty authorization count. Add two fixed-width single-key authorization records. The count of two and the count of zero have identical encoded widths. Set the required fee to this byte length times R. Reject dust, overflow or a fee above 1,000 grains. Repeat until the fee is unchanged, up to four passes. If a one-grain reduction makes the encoded change grow by one byte and returns the previous requirement, retain the higher fee and its corresponding draft. Otherwise reject nonconvergence. This matches the pinned wallet's two-output fallback. Recheck the final size, exact authorized fee and minimum relay fee. No donation of dust or automatic one-output fallback is permitted.


Sign the existing Scruple blake3_domain digest with ASCII domain scruple-payjoin-devnet-offer-v3. Concatenate fixed-width fields in this order, without separators. Use 32-byte tip, session, change, destination, creating txid, sender address hash, followed by little-endian height u64, transaction index u32, output index u32, address version u8, coinbase flag u8 (0 or 1), then little-endian u64 input amount, P, exact fee F and rate R (one grain per byte). Verify the 83-byte sender public key matches the coin and check its 176-byte SQIsign proof. The proof cannot replace the two transaction authorizations.

For sender value A and receiver value B require exactly two unique inputs, four distinct single-key addresses and two canonical outputs with values A − P − F for sender change and B + P for the receiver. Reject arithmetic overflow, dust, unknown or pending inputs, untrusted descriptors, extra outputs and invalid signatures. Reconstruct from local data and verify the receiver signature before sender signing. Both parties MUST use ordinary Scruple sighash and existing consensus verification. A changed tip or remapped outpoint requires fresh validation. The one-shot harness discards its state on error.

## 4. Backward compatibility and activation

Only local devnet is supported. Both parties must speak pj3. The signed offer and request paths are incompatible with pj2. The resulting transaction uses existing Scruple validation rules. No activation height, fork, new P2P message, RPC method, database migration or persistent undo format is proposed. Mainnet and testnet are outside scope.

## 5. Security analysis and threat model

- A dishonest counterparty may propose different inputs, change or fees. Both peers reconstruct the spend from locally resolved coins. The sender verifies the receiver signature before adding its own.
- An expired request cannot revoke a released signature. An absent acknowledgment leaves settlement uncertain. A restarted wallet would need durable reservations and reconciliation before retrying. The fixture discards all session state.
- A local process can observe arguments, interrupt the exchange or consume the one-shot listener. The invitation does not authenticate a remote identity. Frame limits and I/O deadlines do not preempt mining or signature checks.
- A reorganization can replace an input at the same position. Check the full prevout and chain tip. Rejection of a confirmed spend on resubmission does not establish general replay resistance. Majority attacks remain possible.
- The transaction adds no extra persistent outputs compared with an ordinary two-output spend. Existing transaction and witness identifiers retain their distinct semantics. The proof adds no new post-quantum security guarantee.
- If the observer knows the family, equal inputs reveal the amount. Reused addresses and later combined spends can link change. Matching selected public features cannot establish anonymity.

## 6. Implementation footprint and rollout

The prototype keeps transaction policy in src/lib.rs, possession checks in src/proof.rs, local transport in src/http.rs and disposable node setup in src/main.rs. The invoice funding exchange is a test fixture. Node validation and wallet primitives come from the pinned Scruple sources.

First reproduce the local tests for altered terms, unauthorized fees, stale coins, reorgs and lost acknowledgments. Then obtain independent review, publish a complete implementation-independent schema and deterministic test vectors, and compare a second implementation on devnet. No deployment beyond devnet is proposed.

## 7. Open questions for review

1. How should a recipient authenticate the invoice without requiring a public identity?
2. Which state must survive interruption once either side has released a signature?
3. Can independent implementations reproduce all fee and encoding boundaries?
4. How should wallet policy account for later address reuse and co-spending?
