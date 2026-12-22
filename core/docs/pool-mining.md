# Pool Mining

Scruple supports two ways to mine XSL with RandomX:

- **Solo mining** against your own node (`scruple mine --continuous` or the GUI's **Solo Node** mode).
- **Pool mining** against a third-party `scruple-pool-v1` server (`scruple mine --pool ...` or the GUI's **Pool Mining** mode).

Pool mining lets a machine with a small CPU share receive proportional credit without running a full node or waiting for a solo block. The pool operator supplies block templates and tracks shares; the miner verifies the job's network, protocol, and share target before hashing.

The normative wire format is in [`docs/pool-protocol.md`](./pool-protocol.md).

---

## CLI

`scruple mine --pool` connects to a pool over WebSocket instead of local JSON-RPC. It runs continuously until stopped with `Ctrl-C`.

```bash
./target/release/scruple mine \
  --pool wss://pool.example.com/ws \
  --worker rig-01 \
  --wallet ./mainnet-wallet.json \
  --threads 8 \
  --full-mem
```

- `--pool` accepts `ws://` or `wss://`; the URL must include a host and may include a path (for example `/ws`).
- `--worker` is a label for this machine. Use a stable, unique name per rig so the pool can show per-worker statistics.
- `--wallet` uses the wallet's first receive address as the payout address. `--address` (or `--to`) overrides it with an explicit Bech32m address.
- `--network` defaults to `mainnet`. Use `--network testnet` or `--network devnet` only when the pool is on the same network; the client rejects a pool whose `welcome.network` does not match.
- `--threads` and `--full-mem` have the same meaning as in solo mining. `--full-mem` needs roughly 2.5 GB of free RAM (a 2 GB RandomX dataset plus overhead) and is usually much faster; Light mode uses about 256 MB.
- `--rpc` and `--cookie` are ignored in pool mode because the pool supplies templates over the WebSocket.
- `--blocks` cannot be combined with `--pool`.

Use `wss://` for any remote pool. A remote plaintext `ws://` URL is accepted for testing, but the client prints a warning because an on-path attacker could replace templates or the payout address.

---

## GUI

1. Open a wallet, or prepare an explicit payout address for the pool profile.
2. On **Overview & Miner**, switch the miner from **Solo Node** to **Pool Mining**.
3. Click **+ Add Pool** and fill in:
   - **Pool label** — any local name, for example `Community pool`.
   - **Pool URL** — `wss://pool.example.com/ws`.
   - **worker** — a unique name for this machine.
   - **Payout address** — optional. If empty, the open wallet's default Bech32m receive address is used.
4. Click **Save Pool**, choose **CPU Threads** and **Light · 256 MB** / **Full-Memory · 2 GB**, then click **Start Pool Mining**.

Pool profiles are saved locally in `<data-dir>/pools.json`. Scruple does not ship with any hardcoded pool URLs; you choose the endpoint. The miner card shows the selected pool, worker name, payout destination, hashrate, share counts, difficulty, and block-found status.

The GUI uses the same `scruple-pool-v1` client as the CLI. Switching networks changes which payout address formats are valid; use `xsl1...` on mainnet, `txsl1...` on testnet, and `dxsl1...` on devnet.

---

## Troubleshooting

| Message | Meaning | What to check |
| --- | --- | --- |
| `expected ws:// or wss://` | The pool URL has another scheme, such as `https://`. | Use the WebSocket endpoint published by the pool, usually ending in `/ws`. |
| `unsupported pool protocol ...` | The server did not send a `scruple-pool-v1` welcome. | Confirm the pool speaks `scruple-pool-v1`, not a different mining protocol. |
| `pool network mismatch` | The pool's `welcome.network` differs from the miner's `--network`. | Connect to the matching mainnet/testnet/devnet endpoint. |
| `invalid payout address` | The address is malformed or belongs to another network. | Use a network-matched Bech32m address, or clear the custom address and let the wallet supply one. |
| `pool closed connection` / reconnect messages | The WebSocket dropped. | Check the pool endpoint, TLS certificate, and network; the client retries with jittered backoff. |
| Shares accepted but no blocks | The pool's total hashrate is still small relative to the network. | Compare pool hashrate with network hashrate; block discovery is probabilistic. |
| `stale template` (pool-side rejection) | The pool replaced the job after a new tip or template refresh. | Usually transient; if it repeats, check pool health and job refresh behavior. |

A share is not a block. A pool credits shares according to its own accounting and payout rules; only a share that also meets the network target becomes a block.

---

## Security notes

- Use `wss://` for remote pools. `ws://` is appropriate only for a pool on localhost or a trusted LAN.
- The miner sends its payout address and worker name to the pool. It never sends the wallet file, passphrase, or private keys.
- The pool constructs the block template and the coinbase transaction. The `job` message carries only the 85-byte header, not the coinbase, so the protocol relies on the pool to construct a coinbase that pays the advertised address. Join pools you trust, and check the pool's published fee and payout rules.
- A pool can withhold or delay shares and blocks. It cannot spend your wallet funds, because it never receives signing keys.

---

## Pool operators

A compatible pool must implement the server side of [`docs/pool-protocol.md`](./pool-protocol.md):

- Accept the WebSocket connection and validate the first `hello` frame.
- Send `welcome` with the correct `protocol` and `network` before any `job`.
- Supply `job` messages with an 85-byte header, seed hash, network target bits, share difficulty, and nonce range.
- Independently verify every submitted share by re-serializing the header with the submitted nonce and recomputing the RandomX hash.
- Send `share_ack` with `accepted` and `block_found`, and credit only shares that meet the effective share target.
- Handle disconnects, duplicate submissions, stale jobs, and nonce-range exhaustion without losing accepted shares.

Pools are independent services. The Scruple project does not operate or endorse a default pool, and a pool's fee, maturity, and payout policy are outside the consensus rules.
