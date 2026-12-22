# Contributing to Scruple

Thank you for your interest in contributing to **Scruple (`XSL` / `℈`)**. Scruple is designed as a minimalist, post-quantum, CPU-mineable cryptocurrency optimized for long-term ossification, auditability, and bounded hardware requirements.

Because bugs in cryptocurrency software can cause chain splits, consensus failures, or permanent loss of funds, contributions follow strict engineering and review standards.

---

## Guiding Principles

1. **Consensus conservatism & ossification:** The consensus rules in [`SPEC.md`](SPEC.md) are intentionally minimal and frozen for mainnet launch. Changes that touch block/transaction validity, serialization, sighashes, LWMA difficulty, RandomX epoch rotation, or genesis parameters require extraordinary justification, full specification updates, and exhaustive adversarial tests.
2. **Simplicity over cleverness:** Prefer explicit, auditable Rust with clear invariants, checked arithmetic (`checked_add`, `checked_sub`, `saturating_*`), and bounded allocations over abstractions that obscure consensus behavior.
3. **Zero panics on untrusted input:** No peer message, block, transaction, header, or RPC request may ever trigger a `panic!`, `unwrap()`, `expect()`, or integer overflow on a node.
4. **Minimal dependency surface:** Every new crate in `Cargo.toml` expands the supply-chain attack surface. Avoid adding dependencies unless strictly justified, and ensure any addition passes `cargo deny check`.

---

## Codebase Map

| Path | Responsibility | Sensitivity |
| --- | --- | --- |
| [`SPEC.md`](SPEC.md) | Frozen protocol specification | **Consensus-critical** |
| [`src/params.rs`](src/params.rs) | Network constants, genesis seeds, magic bytes, DNS seeds | **Consensus-critical** |
| [`src/types.rs`](src/types.rs) | Core primitives (`Block`, `Transaction`, `OutPoint`, `TxAuth`) | **Consensus-critical** |
| [`src/codec.rs`](src/codec.rs) | Canonical binary serialization & strict wire bounds | **Consensus-critical** |
| [`src/crypto.rs`](src/crypto.rs) | Domain-separated BLAKE3, SQIsign Round-3, Bech32m addresses | **Security-critical** |
| [`src/pow.rs`](src/pow.rs) | RandomX Light/Full-Memory VM, 2,048-block epoch rotation | **Consensus-critical** |
| [`src/chain.rs`](src/chain.rs) | Block/tx validation, LWMA difficulty, reorgs, mempool, RBF, DSProofs | **Consensus-critical** |
| [`src/storage.rs`](src/storage.rs) | ACID `redb` persistence, UTXO set, undo log, pruning, `--txindex` | **State-critical** |
| [`src/p2p.rs`](src/p2p.rs) | Framed TCP P2P, headers-first sync, Dandelion++, subnet diversity, bans | **Network-critical** |
| [`src/rpc.rs`](src/rpc.rs) | Cookie-authenticated HTTP JSON-RPC server & explorer endpoints | **Security-critical** |
| [`src/wallet.rs`](src/wallet.rs) | BIP-39 HD wallet, BYOE, Argon2id+ChaCha20-Poly1305, coin control, `xsl2:` multisig | **Custody-critical** |
| [`src/main.rs`](src/main.rs) | Headless CLI (`node`, `mine`, `wallet`, `send`, `multisig`, `genesis`) | High |
| [`gui/`](gui/) | Pure-Rust `eframe`/`egui` desktop wallet, embedded node, solo miner | Custody / UX |
| [`tests/`](tests/) | Consensus, mempool, P2P, RPC, wallet, multisig, fuzz, and adversarial tests | Verification |

---

## Development Setup

### Prerequisites

- **Rust toolchain:** Stable Rust (MSRV defined in [`Cargo.toml`](Cargo.toml)) with `rustfmt` and `clippy`.
- **C/C++ build toolchain:** Required to compile `randomx-rs` and `sqisign-rs` native bindings (`cmake`, `gcc`/`clang`).
- **Linux GUI libraries** (for `scruple-gui`): Wayland/X11 and OpenGL development headers (e.g., on Debian/Ubuntu: `libwayland-dev libxkbcommon-dev libgl1-mesa-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev`).

### Building & Testing

> **Tip:** Always run the full test suite in `--release` mode. RandomX dataset initialization and SQIsign Round-3 verification are dramatically faster with compiler optimizations enabled.

```bash
# Build both CLI node and desktop GUI in release mode
cargo build --release --workspace

# Run the complete workspace test suite
cargo test --release --workspace

# Run a targeted integration test suite
cargo test --release --test btc_inspired_consensus
cargo test --release --test adversarial_review

# Check formatting and lints
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
```

---

## Submitting a Pull Request

1. **Discuss large changes first:** Open an issue before embarking on major refactors, RPC changes, or architectural changes. (For security vulnerabilities, **never** open a public issue — see [`SECURITY.md`](SECURITY.md).)
2. **Keep PRs focused and atomic:** One logical change per PR. Avoid mixing formatting-only rewrites with functional or consensus changes.
3. **Write tests for every change:**
   - Bug fixes **must** include a regression test that fails before the fix and passes after.
   - Consensus, P2P, or wallet changes should include adversarial/edge-case tests (boundary values, overflow attempts, malformed wire inputs, reorg recovery).
4. **Keep documentation in sync:** Update [`SPEC.md`](SPEC.md), [`README.md`](README.md), and [`CHANGELOG.md`](CHANGELOG.md) when behavior, flags, RPC methods, or user-facing features change.
5. **Commit messages:** Use clear, imperative subjects (e.g., `fix(p2p): reject non-numeric gossip addresses`, `test(chain): cover LWMA timestamp clamping on deep reorg`). Explain *why* in the commit body, not just *what*.
6. **Review process:** PRs touching consensus, cryptography, P2P, or wallet code receive heightened scrutiny and require maintainer sign-off (see [`.github/CODEOWNERS`](.github/CODEOWNERS)).

---

## Code of Conduct

All participants are expected to uphold our [Code of Conduct](CODE_OF_CONDUCT.md).
