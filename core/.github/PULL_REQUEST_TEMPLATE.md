## Summary

<!-- Describe what this PR changes and why. Reference any related issue(s). -->

Closes #

## Change Classification

- [ ] Bug fix (non-breaking)
- [ ] New feature / UX enhancement (non-breaking)
- [ ] Security hardening / adversarial test coverage
- [ ] Documentation / CI / tooling
- [ ] **Consensus / Wire Format / Cryptography change** *(requires explicit justification & `SPEC.md` update)*

## Security & Consensus Checklist

- [ ] No panics (`unwrap`/`expect`), unchecked arithmetic, or unbounded allocations on untrusted P2P/RPC/wire inputs.
- [ ] Consensus rules in [`SPEC.md`](SPEC.md) remain unchanged, **or** `SPEC.md` has been updated and reviewed alongside this change.
- [ ] No private keys, seeds, passphrases, or `.cookie` tokens are logged or persisted with insecure permissions.
- [ ] Added or updated unit/integration/regression tests covering the change and relevant edge cases.
- [ ] Verified locally with `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --release --workspace`.
- [ ] Updated `README.md` / `CHANGELOG.md` if user-facing behavior changed.
