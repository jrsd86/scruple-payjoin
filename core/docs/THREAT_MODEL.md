# Scruple Threat Model

This document summarizes the security boundaries, trust assumptions, cryptographic guarantees, and key threat mitigations of the Scruple (`XSL` / `℈`) protocol and reference client (`scruple` and `scruple-gui`).

For exact consensus constants and wire encodings, see [`SPEC.md`](../SPEC.md). To report a vulnerability, see [`SECURITY.md`](../SECURITY.md).

---

## 1. Security Goals

1. **Post-Quantum Ownership Security:** Unspent outputs remain protected against adversaries equipped with large-scale fault-tolerant quantum computers (Shor's algorithm against ECDSA/Ed25519/Schnorr).
2. **Consensus Integrity & Ossification:** All honest full nodes deterministically converge on the same heaviest valid chain without inflation, double-spends, or non-deterministic validation divergence.
3. **Fair, Accessible Proof-of-Work:** Mining remains CPU-accessible with no premine, no founder allocation, and deterministic genesis derivation.
4. **Bounded Resource Consumption:** Untrusted peers cannot crash, OOM, or stall an honest node via malformed frames, oversized payloads, or invalid blocks/transactions.
5. **Safe Local Custody:** Wallet private keys and BIP-39 seeds are protected at rest, isolated from concurrent writes, and never transmitted over P2P or RPC.

---

## 2. Cryptographic Primitives & Assumptions

| Function | Primitive | Security Assumption & Notes |
| --- | --- | --- |
| Transaction signatures | **SQIsign Round-3 Level 1** (`sqisign-rs`) | Post-quantum isogeny-based signatures (`83 B` pk, `176 B` sig). Compact enough for 1 MB blocks without witness discounts. |
| Hashing / Merkle / Sighash | **BLAKE3** (domain-separated) | 256-bit preimage resistance (128-bit quantum via Grover) and collision resistance. Distinct domain prefixes prevent cross-protocol replay. |
| Proof-of-Work | **RandomX** (`randomx-rs`) | CPU-oriented memory-hard PoW with 2,048-block epoch rotation and 64-block lag to prevent precomputation across epoch boundaries. |
| Wallet KDF & Encryption | **Argon2id + ChaCha20-Poly1305** | Protects encrypted wallet files at rest against offline brute-force and tampering. |
| HD Key Derivation | **BIP-39 + `scruple-hd-v1` + `ChaCha20Rng`** | Deterministic derivation of even receive (`0, 2, ...`) and odd change (`1, 3, ...`) SQIsign keys from a single 24-word mnemonic. |

### Known Cryptographic Risks
- **Post-quantum maturity:** SQIsign is a NIST Round-3 additional signature candidate (not yet standardized). While it offers exceptional compactness, isogeny-based cryptography has undergone fewer decades of cryptanalysis than hash-based signatures (e.g., Wesolowski's 2026 $p^{1/3+o(1)}$ supersingular isogeny analysis motivated the enlarged Round-3 primes). Protocol versioning (`BLOCK_VERSION`, address version bytes) allows future cryptographic agility via a scheduled upgrade if ever required.
- **Variable-time signing & anti-key-reuse:** In `sqisign-rs`, verification is designed to be constant-time while signing is variable-time by design (with published SPA/fault attacks against Cornacchia's algorithm and quaternion signing loops). Avoid heavily reusing a single signing key on shared, multi-tenant, or untrusted hosts; use Scruple's HD address rotation (new receive/change address per transaction and per mined block) and air-gapped `xsl2:` multisig for high-value custody.
- **Non-SUF-CMA signatures:** SQIsign is inherently not strongly unforgeable (ePrint 2026/1305). Scruple isolates consensus `txid` from signature bytes, bounds per-`txid` alternate-witness rechecks in the mempool, and performs P2P SQIsign verification off the global `ChainState` lock.
- **HD derivation crate pinning:** Deterministic HD wallet derivation (`scruple-hd-v1` / `scruple-ms-hd-v1`) feeds `ChaCha20Rng` into `sqisign_rs::generate`. `Cargo.toml` pins exact `sqisign-rs` / `sqisign-verify` patch versions and enforces hardcoded golden public-key vectors so 24-word BIP-39 recovery phrases cannot silently drift across dependency upgrades.

---

## 3. Threat Surfaces & Mitigations

### 3.1 Consensus & Block Validation (`src/chain.rs`, `src/codec.rs`, `src/pow.rs`)
- **Threat:** Malformed wire messages, integer overflow in output summation or fees, malleability of `txid`s, timestamp manipulation of difficulty.
- **Mitigations:**
  - Strict canonical decoding with hard upper bounds (`MAX_BLOCK_SIZE = 1,000,000 B`, `MAX_TX_SIZE = 100,000 B`, `MAX_TX_IO = 1,024`, `MAX_MULTISIG_KEYS = 15`).
  - Zero Script VM and no `OP_RETURN`, eliminating script-execution DoS and complex consensus edge cases.
  - Non-malleable `txid` (excluding authorization data) paired with separate `wtxid` and dual Merkle roots; canonical sorted multisig keys and signatures.
  - Checked/saturating arithmetic throughout validation; strict `CONSENSUS_MIN_OUTPUT = 1 grain`.
  - 60-block LWMA difficulty adjustment with timestamp clamping and `MAX_FUTURE_BLOCK_TIME = 1,200 s`.
  - Coinbase maturity (`24` blocks mainnet, `6` testnet, `2` devnet) protects against post-reorg invalidation cascades.

### 3.2 P2P Networking (`src/p2p.rs`)
- **Threat:** Eclipse attacks, Sybil flooding, cross-network confusion, SSRF/DNS amplification via peer gossip, transaction origin deanonymization, resource exhaustion.
- **Mitigations:**
  - Per-network 4-byte framing magic (`XSL1` / `XSLT` / `XSLD`); mismatched peers are rejected immediately.
  - Headers-first sync validates PoW and header chain continuity before downloading full block bodies.
  - Outbound subnet diversity enforces `/16` IPv4 and `/32` IPv6 caps on untrusted DNS/gossiped peers (explicit `--peer` overrides remain available for trusted LAN clusters).
  - Peer gossip strictly rejects non-numeric hostnames to prevent DNS amplification and SSRF.
  - Misbehavior scoring and IP ban list (including canonicalized IPv4-mapped IPv6 handling to prevent ban evasion).
  - Dandelion++ stem/embargo/fluff relay obscures transaction broadcast origin against passive network observers.

### 3.3 Mempool & Zero-Confirmation Transactions (`src/chain.rs`)
- **Threat:** Mempool flooding, dust spam, RBF pinning, unconfirmed double-spend fraud.
- **Mitigations:**
  - Non-consensus mempool dust policy (`DUST_FLOOR = 5,000 grains`), anti-inscription standardness policy (`MAX_STANDARD_TX_OUTPUTS = 64` outputs per standard tx and supersingular-curve/torsion validation on all `TxAuth::Multisig` cosigner public keys), O(1) `hint_p == 0` basis-search pre-checks, bounded per-`txid` alternate-`wtxid` caching/capping, off-lock P2P SQIsign verification, and bounded mempool size/fee-rate eviction.
  - Explicit Replace-by-Fee (RBF) validation and 0-conf Double-Spend Proofs (DSProofs) for rapid double-spend detection.
  - **Note:** Zero-confirmation transactions are never final; recipients should wait for sufficient block confirmations proportional to transaction value.

### 3.4 Storage & Reorgs (`src/storage.rs`)
- **Threat:** Crash-induced database corruption, partial state writes during reorgs, pruning past reorg depth.
- **Mitigations:**
  - Single-file ACID transactional `redb` storage with atomic block connect/disconnect via persisted undo logs.
  - `--prune <N>` enforces a minimum window (`288` blocks) and is mutually exclusive with `--txindex`. Nodes cannot reorg deeper than `N` blocks; production operators should use `N >= 1000` or archive mode.

### 3.5 JSON-RPC Interface (`src/rpc.rs`)
- **Threat:** Unauthorized local/remote wallet or mining control, credential replay across restarts.
- **Mitigations:**
  - Defaults strictly to localhost (`127.0.0.1`). Exposing `--rpc` on `0.0.0.0` is strongly discouraged and unsupported without an authenticated reverse proxy/tunnel.
  - Fresh random `.cookie` token generated on every node startup with `0600` file permissions; constant-time token comparison.

### 3.6 Wallet Custody & Desktop GUI (`src/wallet.rs`, `gui/`)
- **Threat:** Weak OS entropy at seed generation, concurrent wallet corruption / HD index reuse, plaintext key exposure on disk or in shell history, accidental sends or fee mistakes.
- **Mitigations:**
  - Bring-Your-Own-Entropy (BYOE) support (dice, coin flips, hex, text) mixed with OS RNG by default.
  - Optional Argon2id + ChaCha20-Poly1305 encryption at rest with `0600` atomic file writes and `zeroize` memory scrubbing for sensitive key material.
  - Interactive no-echo passphrase prompts (and `SCRUPLE_PASSPHRASE` env var) avoid leaking passphrases in shell history or `ps`.
  - Exclusive OS sidecar lockfile (`<wallet>.lock`, mode `0600`) prevents concurrent CLI/GUI corruption.
  - Per-block rotating mining payout addresses reduce address reuse.
  - Native offline `xsl2:` M-of-N multisig cosigning allows air-gapped cold storage without a Script VM.
  - GUI enforces explicit amount entry, exact byte/fee `TxBuildPreview`, and two-step **Review & Send → Confirm & Broadcast** confirmation.

---

## 4. Out-of-Scope / Residual Risks

- **Compromised host OS / hardware:** Malware, keyloggers, or physical root access on a machine holding an unlocked hot wallet can steal funds. Use air-gapped `xsl2:` multisig cosigning for high-value storage.
- **51% PoW majority attacks:** Like any Nakamoto-consensus PoW network, an adversary controlling >50% of active RandomX hashrate can censor transactions or reorganize recent blocks.
- **Network-level global passive adversary:** Dandelion++ raises the bar for transaction-origin tracing, but does not provide strong anonymity against a global adversary monitoring all nodes; Tor/VPN transport layers should be considered if IP-level privacy is required.
