# `scruple-pool-v1` Wire Protocol Specification

`scruple-pool-v1` is an open, JSON-over-WebSocket (`wss://` / `ws://`) mining pool protocol for Scruple (`XSL` / `℈`).

---

## 1. Transport & Security

- **Framing**: UTF-8 JSON text frames (`Message::Text`), tagged with `"type"` in `snake_case`. Max recommended frame size: `256 KiB`.
- **TLS recommendation**: Public pools should serve `wss://`. Clients should warn users when connecting to non-loopback `ws://` endpoints because an on-path attacker can swap block templates (`header_hex`) or rewrite `hello.address`.
- **Keepalive**: Clients send periodic `ping` messages (carrying updated `reported_hps`) and servers reply with `pong`. Standard WebSocket control `Ping`/`Pong` frames are also handled at the transport layer.

---

## 2. Target & Hash Comparison Rules

- **RandomX hash comparison**: The 32-byte RandomX hash digest is interpreted as an **unsigned 256-bit big-endian integer** (`U256::from_be_bytes(&hash)`). A hash satisfies a target iff `hash <= target`.
- **`difficulty_to_target(difficulty)`**:
  - For `difficulty <= 1`: `U256::MAX` (`ff..ff`).
  - For `difficulty > 1`: `floor(U256::MAX / difficulty)` via unsigned 256-bit division.
- **Normative share target (`effective_share_target`)**:
  - `net_target = bits_to_target(header.target_bits)` (compact Bitcoin-style `nBits` inside `BlockHeader`).
  - `effective_share_target(share_difficulty, header.target_bits) = max(difficulty_to_target(share_difficulty), net_target)`.
  - Clamping against `net_target` ensures any hash meeting network difficulty is always accepted as a valid share.
- **Single source of truth for targets**:
  - `share_difficulty` is the sole normative share target input across `Job`, `SetDifficulty`, and `ShareAck` (`effective_share_target(share_difficulty, header.target_bits)`).
  - `Job.share_target_hex` (optional, 32-byte lowercase big-endian hex) is informational/advisory only; when present and non-empty, its clamped target (`max(share_target, net_target)`) MUST equal `effective_share_target(share_difficulty, header.target_bits)` or the job is rejected.
  - `Job.network_target_bits` (optional) MUST equal `header.target_bits` when present.
  - Clients MUST ignore `Job`, `SetDifficulty`, `ShareAck`, and `Pong` frames received before a validated `Welcome` handshake.
- **Header & Nonce encoding**:
  - `Job.header_hex` encodes the exact `85`-byte binary `BlockHeader` in lowercase hex (`BlockHeader::BYTE_LEN == 85`).
  - `nonce` is a little-endian `u64` at byte slice `77..85` (`BlockHeader::NONCE_OFFSET..BlockHeader::BYTE_LEN`).
  - Workers iterate only inside the **inclusive** assigned interval `[nonce_start, nonce_end]` (`nonce_start <= nonce <= nonce_end`).

---

## 3. Client -> Server Messages (`PoolClientMsg`)

### `hello` (must be first frame)
```json
{
  "type": "hello",
  "protocol": "scruple-pool-v1",
  "address": "xsl1...",
  "worker": "rig-01",
  "agent": "scruple/0.0.5",
  "reported_hps": 1850
}
```
- `address`: Network-matched reward address (`Bech32m` `xsl1...`/`txsl1...`/`dxsl1...` strongly recommended; legacy `xsl1:`/`xsl2:` supported).

### `submit`
```json
{
  "type": "submit",
  "req_id": 1,
  "job_id": "j-1042-7",
  "nonce": 1099511627779,
  "hash_hex": "00001a...",
  "reported_hps": 1850
}
```
- **Pool trust boundary**: Pools **MUST** independently re-serialize the template header with `nonce` inserted at bytes `77..85`, recompute the RandomX hash for the job's `seed_hash`, and verify `hash <= share_target` (and `hash <= net_target` for block submission). `Submit.hash_hex` is strictly advisory.

### `ping`
```json
{
  "type": "ping",
  "ts": 1796700000,
  "reported_hps": 1850
}
```

---

## 4. Server -> Client Messages (`PoolServerMsg`)

All optional accounting/UI fields carry `#[serde(default)]` so stateless proxies or custom payout models can omit them.

### `welcome`
```json
{
  "type": "welcome",
  "protocol": "scruple-pool-v1",
  "pool_name": "Community Pool",
  "network": "mainnet",
  "fee_bps": 100,
  "maturity": 24,
  "min_payout_grains": 10000000,
  "worker_id": "w-1-a1b2c3d4",
  "share_difficulty": 10000
}
```
- `protocol`: MUST equal `"scruple-pool-v1"`.
- `network`: `"mainnet" | "testnet" | "devnet"`. Clients MUST reject mismatched networks.
- Optional fields (default `0` / `""`): `pool_name`, `fee_bps`, `maturity`, `min_payout_grains`, `worker_id`.

### `job`
```json
{
  "type": "job",
  "job_id": "j-1042-7",
  "height": 1042,
  "header_hex": "<170 lowercase hex chars (85 bytes)>",
  "seed_hash": "<64 lowercase hex chars (32 bytes)>",
  "network_target_bits": 488200114,
  "share_target_hex": "<64 lowercase hex chars>",
  "share_difficulty": 10000,
  "nonce_start": 1099511627776,
  "nonce_end": 2199023255551,
  "clean_jobs": true
}
```
- **`clean_jobs: true`**: Invalidates all prior `job_id`s from this session (e.g., on chain tip advance). Any shares queued for invalidated jobs MUST be dropped locally and rejected if submitted after tip change.
- **`clean_jobs: false`**: Keeps recent job IDs valid (grace window for VarDiff or mempool template refresh on the same tip) while switching miners to the new header/difficulty.

### `set_difficulty` (optional server-pushed VarDiff adjustment)
```json
{
  "type": "set_difficulty",
  "share_difficulty": 25000
}
```
- Updates the worker's normative `share_difficulty` cleanly (`>= 1`) without requiring a new `Job` or cancelling in-flight nonces.

### `share_ack`
```json
{
  "type": "share_ack",
  "req_id": 1,
  "accepted": true,
  "block_found": false,
  "share_difficulty": 10000,
  "pending_grains": 0,
  "paid_grains": 0,
  "accepted_shares": 1,
  "rejected_shares": 0,
  "reason": null
}
```
- Optional fields: `block_found` (`false`), `share_difficulty`, `pending_grains`, `paid_grains`, `accepted_shares`, `rejected_shares`, `reason`. If `accepted_shares`/`rejected_shares` are omitted by a stateless server, clients increment their own session counters.

### `pong`
```json
{
  "type": "pong",
  "ts": 1796700000,
  "pool_hps": 170000,
  "workers": 20,
  "pending_grains": 0
}
```
- Optional fields: `pool_hps`, `workers`, `pending_grains`.

### `error`
```json
{
  "type": "error",
  "code": "invalid_address",
  "message": "Human-readable reason"
}
```
