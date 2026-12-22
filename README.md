# Scruple PayJoin 0.2.3

Local devnet research prototype. Two independent processes construct a collaborative payment directly over loopback. Each runs an in-memory Scruple node with its own wallet, validates the chain and checks the confirmed spend. No external coordinator, public peer service, hosted wallet, or consensus change is needed.

**Use disposable devnet coins only.** Never enter wallet credentials or expose the listener. There is no restart recovery or demonstrated anonymity guarantee. This independent experiment is inspired by PayJoin. It does not implement Bitcoin BIP 78.

## Review request

Start with the [application-layer draft](sip-tbd.md), [internal security review](SECURITY-REVIEW.md) and [controlled privacy study](research/REPORT.md). The draft follows [SIP-0001](https://github.com/scruple-money/sips/blob/master/sip-0001.md). It has no assigned number or upstream approval. The [changelog](CHANGELOG.md) records protocol changes.

Reviewers can help most by checking authorization of the total debit, behavior after a lost acknowledgment and whether a second implementation can reproduce fee rounding. Please use disposable local devnet state. For sensitive findings in upstream Scruple, follow its [private reporting process](https://github.com/scruple-money/scruple/blob/master/SECURITY.md).

## Reproduce

Use a Unix environment with Rust and Cargo (tested with Rust 1.94.0), CMake, make, a C/C++ toolchain and Python 3 for the manual checks. On macOS install the Xcode Command Line Tools as well as Rust and CMake. The source-only launcher builds the locked dependencies on first use. Allow time and network access for that build. No prebuilt binary is required.

```sh
bash run-demo.sh
```

For separate processes, run the command below, then follow the printed command in a second terminal in the same directory within three minutes. Keep the invitation private. Process listings and shell history can expose it. Each attempt uses a new chain and fresh wallets.

```sh
bash run-demo.sh receive 1000000
```

The demo accepts 5,000 through 99,994,000 grains. For the default 10,000,000 grains, Alice gets 89,999,396 in change. Bob gets 110,000,000 including his own input. The default 604-byte spend pays 604 grains. The demo uses the pinned rate of one grain per byte, subject to a 1,000-grain ceiling and a one-grain serialization boundary rule. Expect height 4, two signers, two nodes and replay_rejected true. This flag only checks rejection of the confirmed transaction on resubmission. A lost acknowledgment is ambiguous. Do not automatically retry.

## Validation

```sh
export CMAKE_POLICY_VERSION_MINIMUM=3.5 CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --release --workspace
cargo build --locked
python3 tests/manual.py ./target/debug/scruple-payjoin
python3 tests/launcher.py
```

## Privacy study

Run the following commands from the project root to repeat the label-free comparison and the later-spend experiment. Results are documented in [research/REPORT.md](research/REPORT.md).

```sh
cargo test --locked --test history -- --nocapture > observations.log
python3 research/score.py < observations.log
cargo test --locked --test topology -- --nocapture
```

## Review guide

- src/lib.rs and src/proof.rs implement payment policy and proof verification. The pj3 offer includes an exact fee. Both parties recompute the quote independently. The offer digest commits to the fee and rate. Both peers must upgrade together. Version 0.2.2 cannot participate.
- src/main.rs implements both roles. Its tests confirm unequal funding and simulate a lost final acknowledgment. The interactive demo still uses two 1 XSL coinbases.
- src/http.rs implements a private one-shot HTTP subset. The sender gives the offer exchange one 45-second budget across connection, send and read. The receiver starts its own budget after funding.
- tests/privacy.rs compares alternative spends against the same devnet snapshot. The test checks amounts, size and signer count. It does not measure anonymity in a live population.
- SECURITY-REVIEW.md records the internal review. sip-tbd.md is an unsubmitted draft. RESULTS.txt records local verification. SOURCES.md identifies the pinned core and mint snapshots. No mint service runs.

Development used AI assistance. No independent audit or official endorsement is claimed. The prototype is maintained by jrsd86 and released under the [MIT License](LICENSE). The bundled [Scruple core](core/LICENSE) and [mint](mint/LICENSE) retain their own notices.
