# Security Policy

Scruple (`XSL` / `℈`) is consensus-critical financial software. We take every security report seriously and treat cryptographic, consensus, networking, and wallet-custody vulnerabilities with the highest priority.

---

## Reporting a Vulnerability

**Do NOT open a public GitHub issue, pull request, or discussion for any security vulnerability.**

Please report security vulnerabilities exclusively through **GitHub Private Vulnerability Reporting**:

1. Go to the **Security** tab of [`scruple-money/scruple`](https://github.com/scruple-money/scruple/security/advisories/new).
2. Click **"Report a vulnerability"** to open a private security advisory directly with the maintainers.

### What to Include in a Report

To help us reproduce, triage, and patch the issue as quickly as possible, please include:

- **Affected component(s):** e.g., consensus (`src/chain.rs`), cryptography (`src/crypto.rs`), RandomX PoW (`src/pow.rs`), wire codec (`src/codec.rs`), P2P networking (`src/p2p.rs`), JSON-RPC (`src/rpc.rs`), storage (`src/storage.rs`), HD wallet / multisig (`src/wallet.rs`), or desktop GUI (`gui/`).
- **Network & version:** Commit hash or release tag, target OS/architecture, and network (`mainnet`, `testnet`, `devnet`).
- **Impact assessment:** What an attacker can achieve (e.g., inflation, chain split, signature forgery, remote node crash/OOM, wallet key extraction, unauthorized spend).
- **Reproduction steps or PoC:** Minimal test case, malformed payload, or sequence of RPC/P2P messages.

---

## Severity Classification

| Severity | Scope & Examples |
| --- | --- |
| **Critical** | Consensus inflation / arbitrary minting; SQIsign signature forgery or sighash malleability; chain split / consensus divergence between honest nodes; remote code execution; remote extraction of private keys or BIP-39 seeds. |
| **High** | Remote node crash, panic, or unbounded memory/CPU exhaustion (DoS) over P2P; PoW or LWMA difficulty bypass; eclipse or ban-evasion attacks; wallet coin-selection or multisig signing flaws leading to unintended fund loss; RPC authentication bypass. |
| **Medium** | Mempool pinning or fee-estimation manipulation; P2P peer-table poisoning or Dandelion++ stem deanonymization regressions; local privilege or file-permission issues (`.cookie`, wallet files, lockfiles). |
| **Low** | Non-consensus edge cases, minor information leaks on localhost-only RPC, or UI display discrepancies that do not mislead transaction signing. |

---

## Response Timeline & Disclosure Process

- **Acknowledgment:** Within **48 hours** of receiving a report.
- **Initial triage & severity assessment:** Within **5 business days**.
- **Remediation & coordinated disclosure:**
  - For **Critical** and **High** issues, we will coordinate a fix, regression test, and release before public disclosure.
  - Because Scruple is a decentralized network, consensus-critical or remotely exploitable P2P vulnerabilities may require a quiet upgrade window so node operators can deploy patched binaries before full technical details are published.
  - Once resolved, we will publish a GitHub Security Advisory (and request a CVE where appropriate) crediting the reporter, unless anonymity is requested.

---

## Supported Versions

During the initial `0.0.x` phase, only the latest release and the `master` branch receive security fixes:

| Version | Supported |
| --- | --- |
| `0.0.x` (latest) / `master` | Yes |
| Older snapshots | No |

---

## Maintainer Release Signing Key

Official release tags and `SHA256SUMS.txt.asc` signatures are signed with the following GPG key:

- **Maintainer:** Barry Deen (`barrydeen@protonmail.com`)
- **Key ID:** `017B5EE0BF31899A`
- **Fingerprint:** `5D25 3CCE 56A9 C4D7 71F0 7181 017B 5EE0 BF31 899A`

---

## Safe Harbor

We support good-faith security research. If you test strictly against local `devnet` instances or your own isolated nodes, avoid disrupting public `testnet` or `mainnet` infrastructure, do not attempt to access other users' funds or data, and report findings privately through GitHub Private Vulnerability Reporting, we will treat your research as authorized and will not pursue legal action.

---

## Operational Security for Node & Wallet Operators

- **Never expose JSON-RPC publicly:** Keep `--rpc` bound to `127.0.0.1` (the default). Protect `<data-dir>/.cookie` (`0600`).
- **Encrypt wallets at rest:** Always pass `--encrypt` (or enable wallet encryption in `scruple-gui`) and back up your 24-word BIP-39 phrase offline.
- **Verify release artifacts:** Always verify `SHA256SUMS.txt` and build provenance attestations / maintainer signatures before running prebuilt binaries (see [`docs/RELEASE_PROCESS.md`](docs/RELEASE_PROCESS.md)).
- **Review the threat model:** See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the security boundaries and assumptions of Scruple.
